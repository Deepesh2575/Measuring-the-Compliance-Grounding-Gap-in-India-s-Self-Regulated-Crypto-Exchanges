"""One-command reproducible audit runner with reference drift protection."""

from __future__ import annotations

import argparse
import itertools
import json
import logging
import math
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd
from scipy import stats

from analysis.compliance_grounding_audit import (
    compute_fcr,
    conditional_entropy_and_mi,
    main as compute_primary_audit,
)
from audit.config import DATA_DIR, DELIVERABLES_DIR, REFERENCE_RESULTS_PATH

logger = logging.getLogger(__name__)

RESILIENCE_THRESHOLDS = (60, 70, 75, 80, 85, 90, 100)
COMPLIANCE_THRESHOLDS: tuple[tuple[str, float | None], ...] = (
    ("median", None),
    ("50", 50.0),
    ("52", 52.0),
    ("55", 55.0),
    ("58", 58.0),
)
REFERENCE_TOLERANCE = 0.0051
BOOTSTRAP_RESAMPLES = 10_000


def _read_and_validate_inputs(data_dir: Path = DATA_DIR) -> dict[str, pd.DataFrame]:
    """Load required source CSVs and reject structurally incomplete inputs."""
    inputs = {
        "criteria": pd.read_csv(data_dir / "ordekian_85_criteria.csv"),
        "scores": pd.read_csv(data_dir / "layer1_exchange_scores.csv"),
        "incidents": pd.read_csv(data_dir / "layer2_incidents_2024_2026.csv"),
        "bcms": pd.read_csv(data_dir / "bcms_25_controls_mapping.csv"),
        "source_manifest": pd.read_csv(
            data_dir / "layer1_source_manifest.csv", encoding="utf-8-sig"
        ),
    }
    expected_columns = {
        "criteria": {"criterion_id", "pillar", "requirement_type", "polarity"},
        "scores": {"criterion_id", "pillar", "requirement_type"},
        "incidents": {"incident_id", "exchange", "loss_usd_est", "p1_ded", "p2_ded", "p3_ded", "p4_ded"},
        "bcms": {"bcms_id", "description", "primary_count", "secondary_count", "total_implicated"},
        "source_manifest": {"exchange", "document_type", "source_url", "capture_date", "status"},
    }
    for name, required in expected_columns.items():
        missing = required - set(inputs[name].columns)
        if missing:
            raise ValueError(f"{name} CSV is missing required columns: {sorted(missing)}")

    expected_exchanges = {
        "CoinDCX",
        "WazirX",
        "ZebPay",
        "Unocoin",
        "CoinSwitch",
        "Mudrex",
        "Delta Exchange India",
    }
    if len(inputs["criteria"]) != 85 or len(inputs["scores"]) != 85:
        raise ValueError("The audit requires exactly 85 criteria and 85 score rows.")
    expected_pillars = {
        "Institutional Legitimacy": 9,
        "Operational Risk Management": 23,
        "Exchange Liability": 11,
        "Incident Management & Disclosure": 42,
    }
    if inputs["criteria"]["pillar"].value_counts().to_dict() != expected_pillars:
        raise ValueError("Criterion counts do not match the four registered pillar sizes.")
    if inputs["criteria"]["requirement_type"].value_counts().to_dict() != {
        "Statutory_53": 53,
        "Practice_32": 32,
    }:
        raise ValueError("Criterion statutory/practice counts differ from the benchmark.")
    if set(inputs["criteria"]["criterion_id"]) != set(inputs["scores"]["criterion_id"]):
        raise ValueError("Layer-1 criterion definitions and scores do not align.")
    if inputs["scores"]["criterion_id"].duplicated().any():
        raise ValueError("Layer-1 score criterion IDs must be unique.")
    if set(inputs["incidents"]["exchange"]) - expected_exchanges:
        raise ValueError("Incident ledger contains an exchange outside the registered sample.")
    if len(inputs["incidents"]) != 11 or len(inputs["bcms"]) != 25:
        raise ValueError("The audit requires 11 incidents and 25 BCMS controls.")
    deduction_columns = ("p1_ded", "p2_ded", "p3_ded", "p4_ded")
    deductions = inputs["incidents"][list(deduction_columns)].to_numpy(dtype=float)
    if (
        not np.isfinite(deductions).all()
        or (deductions < 0).any()
        or (deductions > 100).any()
        or not np.isclose(deductions / 5.0, np.round(deductions / 5.0)).all()
    ):
        raise ValueError("Incident pillar deductions must be finite 0-100 multiples of five.")
    incident_columns = {f"INC-{number:02d}" for number in range(1, 12)}
    if not incident_columns.issubset(inputs["bcms"].columns):
        raise ValueError("BCMS mapping lacks one or more incident columns.")
    mapping_values = set(inputs["bcms"][list(incident_columns)].stack().astype(str))
    if not mapping_values.issubset({"P", "S", "-"}):
        raise ValueError(f"BCMS mappings contain unknown relevance codes: {mapping_values}.")
    score_columns = expected_exchanges & set(inputs["scores"].columns)
    if score_columns != expected_exchanges:
        raise ValueError(f"Layer-1 score matrix lacks exchanges: {sorted(expected_exchanges - score_columns)}")
    return inputs


def exact_permutation_test(compliance: np.ndarray, resilience: np.ndarray) -> dict[str, Any]:
    """Compute an exact two-sided Pearson permutation test over all pairings."""
    if len(compliance) != 7 or len(resilience) != 7:
        raise ValueError("The exact permutation test requires the seven-exchange sample.")
    observed = float(stats.pearsonr(compliance, resilience).statistic)
    null_statistics = [
        float(stats.pearsonr(compliance, permuted).statistic)
        for permuted in itertools.permutations(resilience.tolist())
    ]
    if len(null_statistics) != math.factorial(7):
        raise RuntimeError("Exact permutation enumeration did not produce 5,040 assignments.")
    extreme = sum(abs(value) >= abs(observed) - 1e-12 for value in null_statistics)
    return {
        "statistic": round(observed, 4),
        "two_sided_p": round(extreme / len(null_statistics), 4),
        "permutations": len(null_statistics),
        "extreme_permutations": extreme,
    }


def threshold_grid(
    compliance: np.ndarray, resilience: np.ndarray
) -> list[dict[str, Any]]:
    """Evaluate the pre-specified 7-by-5 resilience/compliance threshold grid."""
    cells: list[dict[str, Any]] = []
    for resilience_threshold in RESILIENCE_THRESHOLDS:
        resilient = resilience >= resilience_threshold
        for compliance_label, fixed_threshold in COMPLIANCE_THRESHOLDS:
            compliance_threshold = (
                float(np.median(compliance))
                if fixed_threshold is None
                else fixed_threshold
            )
            high_compliance = compliance >= compliance_threshold
            h_s, h_s_given_c, mutual_information, masking = conditional_entropy_and_mi(
                resilient.astype(int), high_compliance.astype(int)
            )
            fcr = compute_fcr(~resilient, high_compliance)
            cells.append(
                {
                    "resilience_threshold": resilience_threshold,
                    "compliance_threshold_label": compliance_label,
                    "compliance_threshold": round(compliance_threshold, 4),
                    "n_resilient": int(resilient.sum()),
                    "n_high_compliance": int(high_compliance.sum()),
                    "H_S_bits": round(h_s, 4),
                    "H_S_given_C_bits": round(h_s_given_c, 4),
                    "I_SC_bits": round(mutual_information, 4),
                    "M_audit": round(masking, 4),
                    "FCR": fcr,
                }
            )
    if len(cells) != 35:
        raise RuntimeError("The threshold sensitivity grid must contain 35 cells.")
    return cells


def leave_one_out(summary: pd.DataFrame) -> list[dict[str, Any]]:
    """Recompute primary gap and classification metrics after omitting each exchange."""
    rows: list[dict[str, Any]] = []
    for omitted in summary["Exchange"]:
        included = summary.loc[summary["Exchange"] != omitted]
        compliance = included["S_comp"].to_numpy(dtype=float)
        resilience = included["S_resil"].to_numpy(dtype=float)
        high_compliance = compliance >= np.median(compliance)
        resilient = resilience >= 75.0
        correlation = (
            float(stats.pearsonr(compliance, resilience).statistic)
            if np.std(compliance) > 0 and np.std(resilience) > 0
            else None
        )
        _, _, _, masking = conditional_entropy_and_mi(
            resilient.astype(int), high_compliance.astype(int)
        )
        rows.append(
            {
                "omitted_exchange": omitted,
                "n_exchanges": int(len(included)),
                "mean_Delta_CG_L2": round(float(included["Delta_CG_L2"].mean()), 4),
                "mean_Delta_CG_Scalar": round(float(included["Delta_CG_Scalar"].mean()), 4),
                "M_audit": round(masking, 4),
                "FCR": compute_fcr(~resilient, high_compliance),
                "pearson_r": round(correlation, 4) if correlation is not None else None,
            }
        )
    return rows


def alternative_incident_rules(
    summary: pd.DataFrame, incidents: pd.DataFrame
) -> dict[str, Any]:
    """Recalculate resilience under transparent, non-primary event filters."""
    definitions = {
        "all_ledger_incidents": lambda frame: pd.Series(True, index=frame.index),
        "exclude_regulatory_searches": lambda frame: ~frame["category"].str.contains(
            "FEMA Enforcement Search", case=False, na=False
        ),
        "direct_loss_events_only": lambda frame: frame["loss_usd_est"].astype(float) > 0,
    }
    output: dict[str, Any] = {}
    for label, selector in definitions.items():
        selected = incidents.loc[selector(incidents)]
        exchange_rows: list[dict[str, Any]] = []
        for exchange, base in summary.set_index("Exchange").iterrows():
            rows = selected.loc[selected["exchange"] == exchange]
            resil_pillars = [
                max(0.0, 100.0 - float(rows[column].sum()))
                for column in ("p1_ded", "p2_ded", "p3_ded", "p4_ded")
            ]
            resilience_score = float(np.mean(resil_pillars))
            compliance_pillars = [
                float(base[f"S_comp_P{index}"]) for index in range(1, 5)
            ]
            l2_gap = float(np.linalg.norm(
                np.asarray(compliance_pillars) / 100.0
                - np.asarray(resil_pillars) / 100.0
            ) / 2.0)
            exchange_rows.append(
                {
                    "exchange": exchange,
                    "incidents_included": int(len(rows)),
                    "S_resil": resilience_score,
                    "Delta_CG_L2": l2_gap,
                    "Delta_CG_Scalar": abs(float(base["S_comp"]) - resilience_score) / 100.0,
                }
            )
        output[label] = {
            "rule": label,
            "incidents_included": int(len(selected)),
            "incidents_excluded": int(len(incidents) - len(selected)),
            "mean_S_resil": round(float(np.mean([row["S_resil"] for row in exchange_rows])), 2),
            "mean_Delta_CG_L2": round(float(np.mean([row["Delta_CG_L2"] for row in exchange_rows])), 4),
            "mean_Delta_CG_Scalar": round(float(np.mean([row["Delta_CG_Scalar"] for row in exchange_rows])), 4),
            "exchanges": exchange_rows,
        }
    return output


def subset_sensitivity(
    summary: pd.DataFrame, excluded_exchanges: Sequence[str]
) -> dict[str, Any]:
    """Recompute portfolio compliance-grounding metrics after excluding flagged exchanges."""
    excluded_set = set(excluded_exchanges)
    included = summary.loc[~summary["Exchange"].isin(excluded_set)].copy()
    if len(included) < 2:
        raise ValueError("Subset sensitivity requires at least two remaining exchanges.")
    compliance = included["S_comp"].to_numpy(dtype=float)
    resilience = included["S_resil"].to_numpy(dtype=float)
    high_compliance = compliance >= np.median(compliance)
    resilient = resilience >= 75.0
    h_s, h_s_given_c, mutual_information, masking = conditional_entropy_and_mi(
        resilient.astype(int), high_compliance.astype(int)
    )
    pearson_r, pearson_p = stats.pearsonr(compliance, resilience)
    spearman_rho, spearman_p = stats.spearmanr(compliance, resilience)
    return {
        "excluded_exchanges": sorted(excluded_set),
        "included_exchanges": included["Exchange"].tolist(),
        "n_exchanges": int(len(included)),
        "mean_S_comp": round(float(np.mean(compliance)), 2),
        "sd_S_comp": round(float(np.std(compliance, ddof=1)), 2),
        "mean_S_resil": round(float(np.mean(resilience)), 2),
        "sd_S_resil": round(float(np.std(resilience, ddof=1)), 2),
        "mean_Delta_CG_L2": round(float(included["Delta_CG_L2"].mean()), 4),
        "mean_Delta_CG_Scalar": round(float(included["Delta_CG_Scalar"].mean()), 4),
        "H_S_bits": round(h_s, 4),
        "H_S_given_C_bits": round(h_s_given_c, 4),
        "I_SC_bits": round(mutual_information, 4),
        "M_audit": round(masking, 4),
        "FCR": compute_fcr(~resilient, high_compliance),
        "pearson_r": round(float(pearson_r), 4),
        "pearson_p": round(float(pearson_p), 4),
        "spearman_rho": round(float(spearman_rho), 4),
        "spearman_p": round(float(spearman_p), 4),
    }


def _collect_archive_flags(
    source_manifest: pd.DataFrame, scores: pd.DataFrame
) -> dict[str, dict[str, Any]]:
    """Flag exchanges whose public archive is blocked/unverifiable without altering scores."""
    flags: dict[str, dict[str, Any]] = {}
    for exchange, group in source_manifest.groupby("exchange", sort=False):
        statuses = [str(s).strip() for s in group["status"].dropna()]
        archived = [
            str(p).strip()
            for p in group.get("archived_path", pd.Series(dtype=str)).dropna()
            if str(p).strip() and str(p).strip() != "(none archived locally)"
        ]
        if any("unverifiable" in s.lower() or "cloudflare" in s.lower() for s in statuses) or not archived:
            matrix_flag = None
            col = f"{exchange}_archive_status"
            if col in scores.columns:
                vals = scores[col].dropna().astype(str).unique().tolist()
                matrix_flag = vals[0] if vals else None
            flags[str(exchange)] = {
                "status": matrix_flag or "unverifiable – Cloudflare blocked",
                "manifest_statuses": statuses,
                "local_archived_files": len(archived),
                "handling": "flagged_unverifiable_baseline_ex_ante_retained",
            }
            logger.warning(
                "Archive flag for %s: %s (baseline ex-ante scores retained; no local archive)",
                exchange,
                flags[str(exchange)]["status"],
            )
    return flags


def _collect_drift(
    reference: Any, actual: Any, tolerance: float, path: str = ""
) -> list[str]:
    """Return paths whose recomputed shared values exceed tolerance."""
    differences: list[str] = []
    if isinstance(reference, dict) and isinstance(actual, dict):
        for key, expected in reference.items():
            if key in actual:
                differences.extend(
                    _collect_drift(expected, actual[key], tolerance, f"{path}.{key}".strip("."))
                )
        return differences
    if isinstance(reference, list) and isinstance(actual, list):
        if len(reference) != len(actual):
            return [f"{path}: reference length {len(reference)} != actual length {len(actual)}"]
        for index, (expected, observed) in enumerate(zip(reference, actual)):
            differences.extend(
                _collect_drift(expected, observed, tolerance, f"{path}[{index}]")
            )
        return differences
    if isinstance(reference, (int, float)) and not isinstance(reference, bool):
        if not isinstance(actual, (int, float)) or isinstance(actual, bool):
            return [f"{path}: expected numeric reference, got {actual!r}"]
        if not math.isclose(float(reference), float(actual), abs_tol=tolerance, rel_tol=0.0):
            return [f"{path}: reference={reference!r}, recomputed={actual!r}"]
    elif reference != actual:
        return [f"{path}: reference={reference!r}, recomputed={actual!r}"]
    return differences


def run_audit(
    seed: int = 42,
    tolerance: float = REFERENCE_TOLERANCE,
    reference_path: Path = REFERENCE_RESULTS_PATH,
    exclude_unverifiable: bool = False,
) -> dict[str, Any]:
    """Run primary and robustness analyses, then atomically persist validated results."""
    if seed < 0:
        raise ValueError("Seed must be a non-negative integer.")
    if tolerance < 0 or not math.isfinite(tolerance):
        raise ValueError("Tolerance must be a finite non-negative number.")
    inputs = _read_and_validate_inputs()
    reference = json.loads(reference_path.read_text(encoding="utf-8"))

    results = compute_primary_audit(seed=seed, write_results=False)
    summary = pd.read_csv(DELIVERABLES_DIR / "exchange_summary.csv")
    compliance = summary["S_comp"].to_numpy(dtype=float)
    resilience = summary["S_resil"].to_numpy(dtype=float)

    drift = _collect_drift(reference, results, tolerance)
    if drift:
        message = "Recomputed primary results drift from reference: " + "; ".join(drift)
        logger.error(message)
        raise RuntimeError(message)

    archive_flags = _collect_archive_flags(inputs["source_manifest"], inputs["scores"])
    verifiable_sensitivity = subset_sensitivity(summary, sorted(archive_flags))

    if exclude_unverifiable:
        sens_path = DELIVERABLES_DIR / "audit_results_excluding_unverifiable.json"
        sens_payload = {
            "mode": "sensitivity_excluding_unverifiable_exchanges",
            "archive_status_flags": archive_flags,
            **verifiable_sensitivity,
        }
        sens_path.write_text(json.dumps(sens_payload, indent=2), encoding="utf-8")
        logger.info(
            "Wrote verifiable-exchanges-only sensitivity results (%d exchanges, excluding %s) to %s",
            verifiable_sensitivity["n_exchanges"],
            ", ".join(verifiable_sensitivity["excluded_exchanges"]),
            sens_path,
        )
        return sens_payload

    results.update(
        {
            "archive_status_flags": archive_flags,
            "robustness": {
                "seed": seed,
                "bootstrap_resamples": BOOTSTRAP_RESAMPLES,
                "exact_permutation": exact_permutation_test(compliance, resilience),
                "leave_one_out": leave_one_out(summary),
                "verifiable_archives_only_sensitivity": verifiable_sensitivity,
                "threshold_grid": threshold_grid(compliance, resilience),
                "alternative_incident_rules": alternative_incident_rules(
                    summary, inputs["incidents"]
                ),
            },
            "reference_drift_check": {
                "status": "passed",
                "tolerance": tolerance,
                "reference_path": str(reference_path.relative_to(reference_path.parents[1])),
                "compared_fields": len(reference),
            },
        }
    )

    DELIVERABLES_DIR.mkdir(parents=True, exist_ok=True)
    temporary_path = REFERENCE_RESULTS_PATH.with_suffix(".json.tmp")
    try:
        temporary_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
        temporary_path.replace(REFERENCE_RESULTS_PATH)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()
    logger.info("Validated and wrote reproducible results to %s", REFERENCE_RESULTS_PATH)
    return results


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42, help="Bootstrap seed (default: 42)")
    parser.add_argument(
        "--tolerance",
        type=float,
        default=REFERENCE_TOLERANCE,
        help=f"Maximum absolute drift from the checked-in reference (default: {REFERENCE_TOLERANCE})",
    )
    parser.add_argument(
        "--exclude-unverifiable",
        action="store_true",
        help="Run sensitivity analysis excluding unverifiable exchanges (e.g., Unocoin) and write deliverables/audit_results_excluding_unverifiable.json",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for ``python -m audit.run``."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = _parse_args(argv)
    run_audit(
        seed=args.seed,
        tolerance=args.tolerance,
        exclude_unverifiable=args.exclude_unverifiable,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
