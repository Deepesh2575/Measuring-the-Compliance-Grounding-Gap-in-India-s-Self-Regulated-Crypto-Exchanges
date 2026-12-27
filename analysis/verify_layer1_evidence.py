"""Verify Layer 1 Criterion Codings Against Archived Primary Documents.

Scans every exchange's archived documents in data/layer1_docs/ and outputs
deliverables/layer1_evidence_audit.csv containing exact source file names,
line numbers, and verbatim snippets supporting key Layer 1 codings across
Institutional Legitimacy, Operational Risk Management, Exchange Liability,
and Incident Management & Disclosure.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Dict, List, Tuple

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = ROOT / "data" / "layer1_docs"
DATA_DIR = ROOT / "data"
DELIV_DIR = ROOT / "deliverables"
logger = logging.getLogger(__name__)

EXCHANGE_DOCS: Dict[str, List[str]] = {
    "CoinDCX": [
        "coindcx_terms.txt",
        "coindcx_privacy.txt",
        "coindcx_risk_disclosure.txt",
        "coindcx_security.txt",
    ],
    "WazirX": [
        "wazirx_terms.txt",
        "wazirx_privacy.txt",
        "wazirx_security.txt",
        "wazirx_bug_bounty.txt",
    ],
    "ZebPay": [
        "zebpay_legal.txt",
        "zebpay_security.txt",
    ],
    "Unocoin": [],
    "CoinSwitch": [
        "coinswitch_terms.txt",
        "coinswitch_privacy.txt",
        "coinswitch_aml_policy.txt",
        "coinswitch_trading_policy.txt",
        "coinswitch_bug_bounty.txt",
    ],
    "Mudrex": [
        "mudrex_terms.txt",
        "mudrex_security.txt",
    ],
    "Delta Exchange India": [
        "delta_terms.txt",
        "delta_privacy.txt",
    ],
}

EVIDENCE_PATTERNS: Dict[str, Tuple[str, str]] = {
    "ORD-01": ("Identifiable Legal Person", r"neblio\s+technologies|zanmai\s+labs|awlencan|bitcipher\s+labs|rpfas\s+technologies|excelium\s+technologies"),
    "ORD-06": ("Applicable Law - Stated", r"laws\s+of\s+india|governed\s+by\s+(?:the\s+)?laws\s+of\s+india|indian\s+law|jurisdiction"),
    "ORD-07": ("Licensed as Exchange (FIU-IND)", r"fiu[\-\s]?ind|fiu\s+registered|financial\s+intelligence\s+unit|va\d{8}|pmla"),
    "ORD-08": ("Multiple / Cross-Border Licenses", r"austrac|lithuania|mas\b"),
    "ORD-09": ("Security Certificate (ISO 27001 / SOC 2)", r"iso[\s\/\-]*(?:iec\s*)?27001|soc\s*(?:type\s*)?2"),
    "ORD-10": ("Penetration Testing / VAPT", r"penetration\s+testing|vulnerability\s+&\s+penetration|regular\s+security\s+testing"),
    "ORD-11": ("Bug Bounty Program", r"bug\s+bounty|responsible\s+disclosure"),
    "ORD-12": ("24/7 Monitoring / Anomaly Detection", r"24/7\s+monitoring|continuous\s+monitoring|monitoring\s+systems|anomalous\s+activities|anomaly"),
    "ORD-15": ("Independent Security / PoR Audit", r"proof\s+of\s+reserve|independent\s+auditors|third-party\s+reviews|once\s+a\s+year"),
    "ORD-16": ("Personnel Background Check", r"background\s+verification"),
    "ORD-18": ("RBAC / Dual Control", r"role-based\s+basis|dual\s+control"),
    "ORD-19": ("Fund Segregation", r"segregat|identify\s+customer"),
    "ORD-20": ("Omnibus / Pooled Wallet (Adverse)", r"omnibus|pooled\s+wallet|commingled|along\s+with\s+the\s+assets\s+of\s+other\s+users"),
    "ORD-21": ("Hot and Cold Wallets Architecture", r"cold\s+(?:wallet|storage)|custody\s+(?:wallet|infrastructure|service)"),
    "ORD-24": ("Wallet - Multisignature", r"multi[\-\s]?sig(?:nature)?"),
    "ORD-25": ("Wallet - Encryption", r"encryption\s+algorithms|aes[\-\s]?256"),
    "ORD-28": ("Wallet - MPC", r"fireblocks|bitgo|\bmpc\b"),
    "ORD-29": ("Delay Transactions / Time-Locks", r"delayed\s+withdrawals"),
    "ORD-31": ("Investor Protection Fund - Limited", r"investor\s+protection\s+fund"),
    "ORD-37": ("Force Majeure - Cyberattacks (Adverse)", r"force\s+majeure"),
    "ORD-40": ("Accept Liability - Conditional Cap", r"aggregate\s+liability|not\s+exceed|limitation\s+of\s+liability|maximum\s+liability"),
    "ORD-78": ("Will Notify - Account Security Risk", r"(?:personal\s+data\s+breach.*?will\s+(?:inform|notify))|(?:will\s+notify\s+you.*?personal\s+data\s+breach)"),
    "ORD-83": ("Notify Privately", r"inform\s+affected\s+individuals|notify\s+you\s+and\s+any\s+applicable\s+regulator"),
}


def find_first_evidence(files: List[str], pattern: str) -> Tuple[str, int, str]:
    """Find the first matching source line or multiline excerpt in archived files."""
    rx = re.compile(pattern, re.IGNORECASE | re.DOTALL)
    for fname in files:
        fpath = DOCS_DIR / fname
        if not fpath.exists():
            continue
        lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
        for idx, line in enumerate(lines, start=1):
            if rx.search(line):
                snippet = re.sub(r"\s+", " ", line).strip()[:240]
                return fname, idx, snippet
        # Fallback multi-line window check for wrapped PDF clauses
        full_text = "".join(lines)
        m = rx.search(full_text)
        if m:
            line_no = full_text[:m.start()].count("\n") + 1
            s = max(0, m.start() - 40)
            e = min(len(full_text), m.end() + 140)
            snippet = re.sub(r"\s+", " ", full_text[s:e]).strip()
            return fname, line_no, snippet
    return "", 0, ""


def main() -> None:
    """Write the quote and line-number evidence audit."""
    df_scores = pd.read_csv(DATA_DIR / "layer1_exchange_scores.csv")
    rows = []
    for _, srow in df_scores.iterrows():
        cid = srow["criterion_id"]
        if cid not in EVIDENCE_PATTERNS:
            continue
        label, pat = EVIDENCE_PATTERNS[cid]
        for ex, files in EXCHANGE_DOCS.items():
            coded = int(srow[ex])
            sym = srow[f"{ex}_symbol"]
            if not files:
                rows.append({
                    "criterion_id": cid,
                    "criterion_label": label,
                    "exchange": ex,
                    "coded_value": coded,
                    "symbol": sym,
                    "source_file": "unverifiable – Cloudflare blocked (HTTP 403)",
                    "line_number": "",
                    "verbatim_quote": "Live site gated by Cloudflare anti-bot challenge; Dec 6, 2026 ex-ante baseline retained.",
                })
                continue
            fname, line_no, quote = find_first_evidence(files, pat)
            rows.append({
                "criterion_id": cid,
                "criterion_label": label,
                "exchange": ex,
                "coded_value": coded,
                "symbol": sym,
                "source_file": fname or "(not found in archived text)",
                "line_number": line_no if line_no else "",
                "verbatim_quote": quote or "(no matching clause in archived primary documents)",
            })

    DELIV_DIR.mkdir(parents=True, exist_ok=True)
    out_path = DELIV_DIR / "layer1_evidence_audit.csv"
    pd.DataFrame(rows).to_csv(out_path, index=False, encoding="utf-8-sig")
    logger.info("Saved %d evidence audit rows to %s", len(rows), out_path)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    main()
