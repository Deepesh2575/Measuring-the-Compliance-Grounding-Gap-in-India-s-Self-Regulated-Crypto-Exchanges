"""Benchmark Automated Layer 1 T&C Analyzer vs. Human Coding.

Runs app.scanners.tc_analyzer.analyze_policy_text() across the 6 exchanges
with archived primary text in data/layer1_docs/ (excluding Unocoin, whose
live domain returned HTTP 403 Cloudflare anti-bot challenge) and computes
percent agreement and Cohen's kappa against data/layer1_exchange_scores.csv.

NOTE: This measures human-vs-automated-NLP agreement (NOT inter-human coder
reliability; see InterRater_20_Sample in the Excel workbook for human coding).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.scanners.tc_analyzer import analyze_policy_text

DOCS_DIR = ROOT / "data" / "layer1_docs"
DATA_DIR = ROOT / "data"
DELIV_DIR = ROOT / "deliverables"
logger = logging.getLogger(__name__)

PREFIX_MAP = {
    "CoinDCX": "coindcx_*.txt",
    "WazirX": "wazirx_*.txt",
    "ZebPay": "zebpay_*.txt",
    "CoinSwitch": "coinswitch_*.txt",
    "Mudrex": "mudrex_*.txt",
    "Delta Exchange India": "delta_*.txt",
}

SAMPLE_20 = {
    "ORD-01", "ORD-07", "ORD-08", "ORD-09",
    "ORD-10", "ORD-11", "ORD-15", "ORD-19", "ORD-20", "ORD-21", "ORD-28", "ORD-31",
    "ORD-35", "ORD-37", "ORD-40", "ORD-41",
    "ORD-51", "ORD-61", "ORD-78", "ORD-83",
}


def cohens_kappa(y1: np.ndarray, y2: np.ndarray) -> float:
    """Compute Cohen's kappa for the existing NLP-versus-human benchmark."""
    n = len(y1)
    if n == 0:
        return 0.0
    po = float(np.mean(y1 == y2))
    p1 = float(np.mean(y1 == 1))
    p2 = float(np.mean(y2 == 1))
    pe = p1 * p2 + (1.0 - p1) * (1.0 - p2)
    if pe >= 1.0:
        return 1.0 if po == 1.0 else 0.0
    return (po - pe) / (1.0 - pe)


def main() -> None:
    """Write the automated-versus-human NLP agreement summary."""
    df_crit = pd.read_csv(DATA_DIR / "ordekian_85_criteria.csv")
    df_scores = pd.read_csv(DATA_DIR / "layer1_exchange_scores.csv")
    criteria = [
        {
            "id": r["criterion_id"],
            "pillar": r["pillar"],
            "sub_category": r["sub_category"],
            "criterion_name": r["criterion_name"],
            "requirement_type": r["requirement_type"],
            "polarity": r["polarity"],
            "indian_regulatory_mapping": r["indian_regulatory_mapping"],
        }
        for _, r in df_crit.iterrows()
    ]

    summary_rows = []
    all_h, all_a = [], []
    s20_h, s20_a = [], []

    for ex, pat in PREFIX_MAP.items():
        files = sorted(DOCS_DIR.glob(pat))
        blob = "\n".join(
            path.read_text(encoding="utf-8", errors="ignore") for path in files
        )
        nlp_res = analyze_policy_text(blob, criteria)
        pred_map = {item["criterion_id"]: int(item["aligned"]) for item in nlp_res["criteria_results"]}

        h_vec = df_scores[ex].astype(int).values
        a_vec = np.array([pred_map[cid] for cid in df_scores["criterion_id"]], dtype=int)

        mask20 = df_scores["criterion_id"].isin(SAMPLE_20).values
        all_h.extend(h_vec.tolist())
        all_a.extend(a_vec.tolist())
        s20_h.extend(h_vec[mask20].tolist())
        s20_a.extend(a_vec[mask20].tolist())

        summary_rows.append({
            "exchange": ex,
            "s_comp_human": round(100.0 * float(h_vec.mean()), 2),
            "s_comp_nlp": round(100.0 * float(a_vec.mean()), 2),
            "agreement_85_pct": round(100.0 * float(np.mean(h_vec == a_vec)), 2),
            "kappa_85": round(cohens_kappa(h_vec, a_vec), 4),
            "agreement_20_pct": round(100.0 * float(np.mean(h_vec[mask20] == a_vec[mask20])), 2),
            "kappa_20": round(cohens_kappa(h_vec[mask20], a_vec[mask20]), 4),
        })

    all_h_arr = np.array(all_h)
    all_a_arr = np.array(all_a)
    s20_h_arr = np.array(s20_h)
    s20_a_arr = np.array(s20_a)
    summary_rows.append({
        "exchange": "POOLED_6_EXCHANGES",
        "s_comp_human": round(100.0 * float(all_h_arr.mean()), 2),
        "s_comp_nlp": round(100.0 * float(all_a_arr.mean()), 2),
        "agreement_85_pct": round(100.0 * float(np.mean(all_h_arr == all_a_arr)), 2),
        "kappa_85": round(cohens_kappa(all_h_arr, all_a_arr), 4),
        "agreement_20_pct": round(100.0 * float(np.mean(s20_h_arr == s20_a_arr)), 2),
        "kappa_20": round(cohens_kappa(s20_h_arr, s20_a_arr), 4),
    })

    out_df = pd.DataFrame(summary_rows)
    DELIV_DIR.mkdir(parents=True, exist_ok=True)
    out_path = DELIV_DIR / "nlp_vs_human_agreement.csv"
    out_df.to_csv(out_path, index=False, encoding="utf-8-sig")
    logger.info("NLP agreement summary:\n%s", out_df.to_string(index=False))
    logger.info("Saved NLP agreement to %s", out_path)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    main()
