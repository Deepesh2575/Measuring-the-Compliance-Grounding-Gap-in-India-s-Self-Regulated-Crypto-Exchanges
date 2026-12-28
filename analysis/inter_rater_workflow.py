"""Generate blinded second-coder templates and reliability reports."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
DELIVERABLES_DIR = ROOT / "deliverables"
logger = logging.getLogger(__name__)

CODING_STATE_TO_ALIGNED = {
    "✓": 1,
    "(✓)": 1,
    "(×)": 0,
    "(✗)": 0,
    "×": 0,
    "✗": 0,
}
UNASSESSABLE_STATE = "unassessable"
EXCHANGES = (
    "CoinDCX",
    "WazirX",
    "ZebPay",
    "Unocoin",
    "CoinSwitch",
    "Mudrex",
    "Delta Exchange India",
)


def cohens_kappa(first: np.ndarray, second: np.ndarray) -> float | None:
    """Return Cohen's unweighted kappa, or ``None`` when it is undefined."""
    if len(first) != len(second):
        raise ValueError("Rater arrays must have identical lengths.")
    if len(first) == 0:
        return None
    observed = float(np.mean(first == second))
    first_positive = float(np.mean(first == 1))
    second_positive = float(np.mean(second == 1))
    expected = first_positive * second_positive + (1 - first_positive) * (1 - second_positive)
    if np.isclose(expected, 1.0):
        return None
    return (observed - expected) / (1.0 - expected)


def _sample_criteria(criteria: pd.DataFrame, count: int, seed: int) -> pd.DataFrame:
    """Draw a deterministic sample approximately balanced across the four pillars."""
    pillars = sorted(criteria["pillar"].dropna().unique().tolist())
    if count < len(pillars) or count > len(criteria):
        raise ValueError(f"criteria_count must be between {len(pillars)} and {len(criteria)}.")
    rng = np.random.default_rng(seed)
    base, remainder = divmod(count, len(pillars))
    selected: list[pd.DataFrame] = []
    for index, pillar in enumerate(pillars):
        group = criteria.loc[criteria["pillar"] == pillar]
        quota = base + (1 if index < remainder else 0)
        if quota > len(group):
            raise ValueError(f"Sample size exceeds available criteria for pillar {pillar!r}.")
        positions = rng.choice(len(group), size=quota, replace=False)
        selected.append(group.iloc[positions])
    return pd.concat(selected, ignore_index=True).sample(
        frac=1, random_state=seed
    ).reset_index(drop=True)


def _document_inventory(manifest: pd.DataFrame, exchange: str) -> str:
    """Return archived document paths or an explicit missing-archive statement."""
    ex_rows = manifest.loc[manifest["exchange"] == exchange]
    rows = ex_rows["archived_path"]
    paths: list[str] = []
    for value in rows.dropna():
        paths.extend(
            path.strip()
            for path in str(value).split(";")
            if path.strip() and path.strip() != "(none archived locally)"
        )
    if paths:
        return "; ".join(dict.fromkeys(paths))
    statuses = [str(s).strip() for s in ex_rows.get("status", pd.Series(dtype=str)).dropna()]
    if any("unverifiable" in s.lower() or "cloudflare" in s.lower() for s in statuses):
        return "unverifiable – Cloudflare blocked (no local document archived)"
    return "No local document listed in source manifest"


def create_template(
    criteria_count: int = 20,
    exchange_count: int = 7,
    seed: int = 42,
    criteria_path: Path = DATA_DIR / "ordekian_85_criteria.csv",
    scores_path: Path = DATA_DIR / "layer1_exchange_scores.csv",
    manifest_path: Path = DATA_DIR / "layer1_source_manifest.csv",
    template_path: Path = DELIVERABLES_DIR / "inter_rater_template.csv",
    key_path: Path = DELIVERABLES_DIR / "inter_rater_pairing_key.csv",
) -> tuple[Path, Path]:
    """Create a blinded CSV for the second coder and a separate local pairing key."""
    if not 1 <= exchange_count <= len(EXCHANGES):
        raise ValueError(f"exchange_count must be between 1 and {len(EXCHANGES)}.")
    criteria = pd.read_csv(criteria_path, encoding="utf-8-sig")
    scores = pd.read_csv(scores_path, encoding="utf-8-sig")
    manifest = pd.read_csv(manifest_path, encoding="utf-8-sig")
    sampled_criteria = _sample_criteria(criteria, criteria_count, seed)
    rng = np.random.default_rng(seed + 1)
    exchanges = sorted(rng.choice(EXCHANGES, size=exchange_count, replace=False).tolist())
    exchange_labels = {
        exchange: (f"{exchange}_symbol", exchange)
        for exchange in exchanges
    }

    score_lookup = scores.set_index("criterion_id")
    template_rows: list[dict[str, Any]] = []
    key_rows: list[dict[str, Any]] = []
    for criterion in sampled_criteria.to_dict(orient="records"):
        criterion_id = str(criterion["criterion_id"])
        polarity = str(criterion["polarity"])
        polarity_rule = (
            "Aligned (✓/(✓)) if present in public docs"
            if polarity.lower() == "positive"
            else "Adverse criterion: Aligned (✓/(✓)) ONLY if absent/not claimed; Not Aligned (✗/(×)) if present"
        )
        for exchange in exchanges:
            symbol_column, aligned_column = exchange_labels[exchange]
            template_rows.append(
                {
                    "criterion_id": criterion_id,
                    "pillar": criterion["pillar"],
                    "sub_category": criterion["sub_category"],
                    "criterion_name": criterion["criterion_name"],
                    "requirement_type": criterion["requirement_type"],
                    "polarity": polarity,
                    "coding_rule_hint": polarity_rule,
                    "mica_dora_ref": criterion.get("mica_dora_ref", ""),
                    "indian_regulatory_mapping": criterion.get("indian_regulatory_mapping", ""),
                    "exchange": exchange,
                    "source_inventory": _document_inventory(manifest, exchange),
                    "second_coder_state": "",
                    "evidence_file_page_or_paragraph": "",
                    "quote_or_reason": "",
                }
            )
            source_score = score_lookup.loc[criterion_id]
            key_rows.append(
                {
                    "criterion_id": criterion_id,
                    "exchange": exchange,
                    "primary_aligned": int(source_score[aligned_column]),
                    "primary_symbol": str(source_score[symbol_column]),
                }
            )

    template_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(template_rows).to_csv(
        template_path, index=False, encoding="utf-8-sig"
    )
    pd.DataFrame(key_rows).to_csv(key_path, index=False, encoding="utf-8-sig")
    logger.info(
        "Created blind template at %s and private pairing key at %s",
        template_path,
        key_path,
    )
    return template_path, key_path


def score_template(
    template_path: Path,
    key_path: Path,
    report_path: Path = DELIVERABLES_DIR / "inter_rater_report.json",
    simulated: bool = False,
) -> dict[str, Any]:
    """Calculate pre-adjudication agreement using completed coder ratings."""
    template = pd.read_csv(template_path, dtype=str, keep_default_na=False, encoding="utf-8-sig")
    key = pd.read_csv(key_path, encoding="utf-8-sig")
    required_template = {"criterion_id", "exchange", "second_coder_state"}
    required_key = {"criterion_id", "exchange", "primary_aligned", "primary_symbol"}
    if missing := required_template - set(template.columns):
        raise ValueError(f"Completed template is missing columns: {sorted(missing)}")
    if missing := required_key - set(key.columns):
        raise ValueError(f"Pairing key is missing columns: {sorted(missing)}")
    if template.duplicated(["criterion_id", "exchange"]).any():
        raise ValueError("Template contains duplicate criterion/exchange ratings.")

    merged = template.merge(
        key, how="left", on=["criterion_id", "exchange"], validate="one_to_one"
    )
    if merged["primary_aligned"].isna().any():
        raise ValueError("Pairing key does not cover every template criterion/exchange pair.")
    states = merged["second_coder_state"].str.strip()
    states = states.where(states.str.lower() != UNASSESSABLE_STATE, UNASSESSABLE_STATE)
    invalid = sorted(set(states) - set(CODING_STATE_TO_ALIGNED) - {UNASSESSABLE_STATE, ""})
    if invalid:
        raise ValueError(
            f"Unknown second-coder states: {invalid}. "
            "Use one of: ✓, (✓), (×), ×, or unassessable."
        )
    missing_count = int(states.isin({UNASSESSABLE_STATE, ""}).sum())
    assessable = merged.loc[~states.isin({UNASSESSABLE_STATE, ""})].copy()
    if assessable.empty:
        raise ValueError("No assessable second-coder ratings were supplied.")

    second_aligned = states.loc[assessable.index].map(CODING_STATE_TO_ALIGNED).to_numpy(dtype=int)
    primary_aligned = assessable["primary_aligned"].to_numpy(dtype=int)
    matches = int(np.sum(primary_aligned == second_aligned))
    kappa_val = cohens_kappa(primary_aligned, second_aligned)
    assessable = assessable.assign(
        _primary_aligned=primary_aligned,
        _second_aligned=second_aligned,
        _match=(primary_aligned == second_aligned),
    )
    by_exchange: dict[str, dict[str, Any]] = {}
    for ex_name, grp in assessable.groupby("exchange", sort=True):
        ex_matches = int(grp["_match"].sum())
        by_exchange[str(ex_name)] = {
            "assessable_pairs": int(len(grp)),
            "exact_matches": ex_matches,
            "percent_agreement": round(100.0 * ex_matches / len(grp), 4),
        }
    is_simulated = simulated or ("simulated" in template_path.name.lower())
    report: dict[str, Any] = {
        "method": "Cohen's unweighted kappa on binary aligned/not-aligned labels",
        "pre_adjudication": True,
        "simulated_for_testing": is_simulated,
        "data_origin": (
            "simulated_for_workflow_testing"
            if is_simulated
            else "independent_human_second_coder"
        ),
        "human_validation_status": "prospective" if is_simulated else "completed",
        "note": (
            "Computed from simulated second-coder responses for workflow testing only; human second-coder validation remains prospective."
            if is_simulated
            else "Computed from independent pre-adjudication second-coder ratings."
        ),
        "total_sampled_pairs": int(len(template)),
        "assessable_pairs": int(len(assessable)),
        "unassessable_or_blank_pairs": missing_count,
        "exact_matches": matches,
        "percent_agreement": round(100.0 * matches / len(assessable), 4),
        "cohens_kappa": round(kappa_val, 4) if kappa_val is not None else None,
        "kappa_status": (
            "defined"
            if kappa_val is not None
            else "undefined: expected agreement is 1.0 (single-category ratings)"
        ),
        "agreement_by_exchange": by_exchange,
        "coding_state_counts": {
            state: int((states == state).sum())
            for state in (*CODING_STATE_TO_ALIGNED, UNASSESSABLE_STATE, "")
            if (states == state).any()
        },
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    logger.info("Wrote inter-rater report to %s", report_path)
    return report


def main(argv: Sequence[str] | None = None) -> int:
    """Run the template-generation or report-scoring CLI workflow."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    sample_parser = subparsers.add_parser("sample", help="Create blinded coder CSV and local key")
    sample_parser.add_argument("--criteria-count", type=int, default=20)
    sample_parser.add_argument("--exchange-count", type=int, default=7)
    sample_parser.add_argument("--seed", type=int, default=42)
    sample_parser.add_argument("--template", type=Path, default=DELIVERABLES_DIR / "inter_rater_template.csv")
    sample_parser.add_argument("--key", type=Path, default=DELIVERABLES_DIR / "inter_rater_pairing_key.csv")
    score_parser = subparsers.add_parser("score", help="Score a completed second-coder template")
    score_parser.add_argument(
        "--template",
        type=Path,
        default=DELIVERABLES_DIR / "inter_rater_template.csv",
        help="Completed second-coder CSV (default: deliverables/inter_rater_template.csv)",
    )
    score_parser.add_argument(
        "--key",
        type=Path,
        default=DELIVERABLES_DIR / "inter_rater_pairing_key.csv",
        help="Private first-coder pairing key CSV (default: deliverables/inter_rater_pairing_key.csv)",
    )
    score_parser.add_argument("--report", type=Path, default=DELIVERABLES_DIR / "inter_rater_report.json")
    score_parser.add_argument(
        "--simulated",
        action="store_true",
        help="Explicitly mark the resulting report as a simulated workflow-testing run.",
    )
    args = parser.parse_args(argv)

    if args.command == "sample":
        create_template(
            criteria_count=args.criteria_count,
            exchange_count=args.exchange_count,
            seed=args.seed,
            template_path=args.template,
            key_path=args.key,
        )
    else:
        score_template(args.template, args.key, args.report, simulated=args.simulated)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
