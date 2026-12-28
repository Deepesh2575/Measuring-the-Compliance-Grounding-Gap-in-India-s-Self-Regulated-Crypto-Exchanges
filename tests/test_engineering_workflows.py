"""Focused tests for reproducibility, evidence extraction, and dependency BOMs."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from analysis.fetch_current_documents import _assess_usability
from analysis.inter_rater_workflow import (
    CODING_STATE_TO_ALIGNED,
    cohens_kappa,
    create_template,
    score_template,
)
from app.scanners.cbom_scanner import scan_dependency_file
from app.scanners.tc_analyzer import extract_liability_clauses
from app.database import Base
from app.models.db_models import CBOMScan, ZKPAttestation
from app.models.schemas import IncidentCreateRequest
from app.routers.layer2 import router as layer2_router
from app.seed import seed_database
from app.zkp.legacy_key_demo import run_legacy_key_verification_demo
from audit.run import _collect_archive_flags, exact_permutation_test, subset_sensitivity, threshold_grid


def test_dependency_cbom_matches_local_advisory_snapshot(tmp_path: Path) -> None:
    snapshot = tmp_path / "advisories.json"
    snapshot.write_text(
        json.dumps(
            {
                "snapshot_date": "2026-12-01",
                "advisories": [
                    {
                        "id": "TEST-ADVISORY-1",
                        "summary": "Fixture advisory for the scanner test.",
                        "affected": [
                            {
                                "package": {"ecosystem": "PyPI", "name": "requests"},
                                "versions": ["2.31.0"],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    result = scan_dependency_file(
        "requirements.txt",
        "requests==2.31.0\nurllib3>=2.0\n",
        advisory_snapshot_path=snapshot,
    )

    assert result["component_count"] == 2
    assert result["vulnerability_count"] == 1
    assert result["bom"]["specVersion"] == "1.6"
    assert result["bom"]["components"][0]["purl"].startswith("pkg:pypi/")
    assert result["bom"]["vulnerabilities"][0]["id"] == "TEST-ADVISORY-1"
    assert result["advisory_coverage"]["components_with_unresolved_versions"] == 1
    assert result["advisory_coverage"]["complete"] is False


def test_dependency_cbom_parses_package_lock_and_rejects_paths() -> None:
    lock = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "fixture"},
                "node_modules/@sample/library": {"version": "1.2.3"},
            },
        }
    )
    result = scan_dependency_file("package-lock.json", lock)
    assert result["components"][0]["name"] == "@sample/library"
    assert result["components"][0]["version"] == "1.2.3"
    with pytest.raises(ValueError, match="filename"):
        scan_dependency_file("../requirements.txt", "requests==2.31.0")


def test_dependency_cbom_api_works_offline() -> None:
    api = FastAPI()
    api.include_router(layer2_router)
    with TestClient(api) as client:
        response = client.post(
            "/api/layer2/scan-dependencies",
            json={"filename": "requirements.txt", "content": "requests==2.31.0"},
        )
    assert response.status_code == 200
    assert response.json()["bom"]["specVersion"] == "1.6"
    assert response.json()["advisory_coverage"]["complete"] is False


def test_inter_rater_template_is_blind_and_scores_second_coder(tmp_path: Path) -> None:
    template_path = tmp_path / "coder.csv"
    key_path = tmp_path / "private_key.csv"
    report_path = tmp_path / "report.json"
    create_template(
        criteria_count=4,
        exchange_count=2,
        seed=3,
        template_path=template_path,
        key_path=key_path,
    )
    template = pd.read_csv(template_path, keep_default_na=False, encoding="utf-8-sig")
    key = pd.read_csv(key_path, encoding="utf-8-sig")
    assert "primary_aligned" not in template.columns
    assert len(template) == 8
    state_by_symbol = {"✓": "✓", "(✓)": "(✓)", "(×)": "(×)", "✗": "×"}
    paired = template.merge(key, on=["criterion_id", "exchange"], validate="one_to_one")
    template["second_coder_state"] = paired["primary_symbol"].map(state_by_symbol)
    template.to_csv(template_path, index=False, encoding="utf-8-sig")

    report = score_template(template_path, key_path, report_path)
    assert report["assessable_pairs"] == 8
    assert report["percent_agreement"] == 100.0
    assert report["cohens_kappa"] == 1.0
    assert json.loads(report_path.read_text(encoding="utf-8"))["pre_adjudication"] is True


def test_inter_rater_kappa_reports_single_category_as_undefined() -> None:
    assert cohens_kappa(
        pd.Series([1, 1]).to_numpy(), pd.Series([1, 1]).to_numpy()
    ) is None
    assert CODING_STATE_TO_ALIGNED["(✓)"] == 1
    assert CODING_STATE_TO_ALIGNED["(×)"] == 0


def test_incident_input_rejects_invalid_date_urls_and_deduction_scale() -> None:
    request = {
        "exchange_slug": "coindcx",
        "date": "2024-07-18",
        "category": "Operational incident",
        "primary_vector": "Fixture event",
        "source_urls": ["https://example.com/a", "https://news.example.org/b"],
    }
    with pytest.raises(ValueError, match="day is out of range"):
        IncidentCreateRequest(**{**request, "date": "2024-02-31"})
    with pytest.raises(ValueError, match="HTTP"):
        IncidentCreateRequest(
            **{
                **request,
                "source_urls": ["file://example.com/a", "https://news.example.org/b"],
            }
        )
    with pytest.raises(ValueError, match="multiples of five"):
        IncidentCreateRequest(**{**request, "p1_ded": 12.5})


def test_archive_usability_explicitly_flags_page_title_or_http_failure() -> None:
    usability, reason = _assess_usability(
        "terms", 403, "Welcome", "Terms and conditions", ""
    )
    assert usability == "not_usable"
    assert "HTTP response was not successful" in reason
    assert "shorter than 1,000 characters" in reason


def test_liability_extractor_returns_exact_quote_spans_for_all_11_criteria() -> None:
    criteria = [
        {
            "id": f"ORD-{number:02d}",
            "criterion_name": f"Criterion {number}",
            "sub_category": "Exchange Liability",
            "indian_regulatory_mapping": "",
        }
        for number in range(33, 44)
    ]
    text = (
        "Our aggregate liability shall not exceed INR 5,000. "
        "Force Majeure includes cyberattacks and hacks."
    )

    clauses = extract_liability_clauses(text, criteria)
    by_id = {clause["criterion_id"]: clause for clause in clauses}
    assert len(clauses) == 11
    assert by_id["ORD-37"]["clause_type"] == "force_majeure"
    assert by_id["ORD-37"]["matched"] is True
    assert by_id["ORD-40"]["matched"] is True
    for clause in (by_id["ORD-37"], by_id["ORD-40"]):
        span = clause["span"]
        assert text[span["start"] : span["end"]] == clause["quote"]


def test_pedagogical_legacy_key_demo_detects_rotated_key_failure() -> None:
    result = run_legacy_key_verification_demo()
    assert result["key_generation_performed"] is True
    assert result["signed_with_legacy_key"] is True
    assert result["signature_valid_under_legacy_key"] is True
    assert result["verification_with_rotated_active_key"] is False
    assert result["legacy_key_verification_failure_detected"] is True
    assert "PEDAGOGICAL_ONLY" in result["label"]


def test_production_seed_uses_csv_data_without_synthetic_baselines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.seed as seed_module

    engine = create_engine(f"sqlite:///{(tmp_path / 'production.db').as_posix()}")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    monkeypatch.setattr(seed_module, "APP_ENV", "production")
    try:
        result = seed_database(session, force=True)
        assert result["exchanges"] == 7
        assert result["criteria"] == 85
        assert result["incidents"] == 11
        assert session.query(CBOMScan).count() == 0
        assert session.query(ZKPAttestation).count() == 0
    finally:
        session.close()
        engine.dispose()


def test_robustness_helpers_run_exactly_5040_permutations_and_35_cells() -> None:
    compliance = pd.Series([56.47, 54.12, 55.29, 45.88, 48.24, 49.41, 50.59]).to_numpy()
    resilience = pd.Series([43.75, 46.25, 88.75, 77.50, 100, 87.50, 87.50]).to_numpy()
    permutation = exact_permutation_test(compliance, resilience)
    assert permutation["permutations"] == 5040
    assert 0 <= permutation["two_sided_p"] <= 1
    assert len(threshold_grid(compliance, resilience)) == 35


def test_unocoin_marked_unverifiable_cloudflare_blocked_and_flagged() -> None:
    manifest = pd.read_csv("data/layer1_source_manifest.csv", encoding="utf-8-sig")
    scores = pd.read_csv("data/layer1_exchange_scores.csv", encoding="utf-8-sig")

    unocoin_status = manifest.loc[manifest["exchange"] == "Unocoin", "status"].iloc[0]
    assert "unverifiable" in unocoin_status.lower()
    assert "cloudflare blocked" in unocoin_status.lower()
    assert "Unocoin_archive_status" in scores.columns
    assert set(scores["Unocoin_archive_status"]) == {"unverifiable – Cloudflare blocked"}

    flags = _collect_archive_flags(manifest, scores)
    assert "Unocoin" in flags
    assert flags["Unocoin"]["handling"] == "flagged_unverifiable_baseline_ex_ante_retained"


def test_default_osv_snapshot_is_populated_and_marks_partial_coverage() -> None:
    result = scan_dependency_file("requirements.txt", "requests==2.31.0\n")
    assert result["vulnerability_count"] >= 1
    assert result["advisory_coverage"]["advisories_in_snapshot"] >= 5
    assert result["advisory_coverage"]["status"] == "local_snapshot_checked"
    assert result["advisory_coverage"]["complete"] is False


def test_simulated_inter_rater_report_is_explicitly_labelled(tmp_path: Path) -> None:
    report = score_template(
        Path("deliverables/inter_rater_simulated_responses.csv"),
        Path("deliverables/inter_rater_pairing_key.csv"),
        tmp_path / "sim_report.json",
        simulated=True,
    )
    assert report["simulated_for_testing"] is True
    assert report["human_validation_status"] == "prospective"
    assert report["total_sampled_pairs"] == 80
    assert report["assessable_pairs"] == 60
    assert 0.0 <= report["percent_agreement"] <= 100.0
    assert report["cohens_kappa"] is not None


def test_paper_numbers_match_audit_results_json() -> None:
    results = json.loads(
        Path("deliverables/audit_results.json").read_text(encoding="utf-8")
    )
    tex = Path("paper/main.tex").read_text(encoding="utf-8")
    pillars = pd.read_csv("deliverables/pillar_summary.csv")
    exchanges = pd.read_csv("deliverables/exchange_summary.csv")

    expected_tokens = [
        f"{results['total_verified_loss_usd'] / 1e6:.2f}",
        f"{results['mean_S_comp']:.2f}",
        f"{results['sd_S_comp']:.2f}",
        f"{results['mean_S_resil']:.2f}",
        f"{results['mean_Delta_CG_L2']:.4f}",
        f"{results['ci95_Delta_CG_L2'][0]:.4f}",
        f"{results['ci95_Delta_CG_L2'][1]:.4f}",
        f"{results['mean_Delta_CG_Scalar']:.4f}",
        f"{results['ci95_Delta_CG_Scalar'][0]:.4f}",
        f"{results['ci95_Delta_CG_Scalar'][1]:.4f}",
        f"{results['H_S_bits']:.4f}",
        f"{results['H_S_given_C_bits']:.4f}",
        f"{results['I_SC_bits']:.4f}",
        f"{results['M_audit']:.4f}",
        f"{results['ci95_M_audit'][0]:.4f}",
        f"{results['ci95_M_audit'][1]:.4f}",
        f"{results['FCR']['fcr_exact']:.2f}",
        f"{results['FCR']['fcr_smoothed']:.2f}",
        f"{results['ci95_FCR_smoothed'][0]:.4f}",
        f"{results['ci95_FCR_smoothed'][1]:.4f}",
        f"{results['pearson_r']:.4f}",
        f"{results['pearson_p']:.4f}",
        f"{results['ci95_pearson_r'][0]:.4f}",
        f"{results['ci95_pearson_r'][1]:.4f}",
        f"{results['spearman_rho']:.4f}",
        f"{results['spearman_p']:.4f}",
        f"{results['sensitivity']['threshold_55_compliance']['M_audit']:.4f}",
        f"{results['sensitivity']['strict_zero_incident_resilience']['M_audit']:.4f}",
        f"{results['sensitivity']['three_state_discretization']['M_audit']:.4f}",
    ]
    for token in expected_tokens:
        assert token in tex, f"Missing/drifted value {token!r} in paper/main.tex"

    for _, row in pillars.iterrows():
        for col in ("Mean_S_comp", "SD_S_comp", "Mean_S_resil", "SD_S_resil", "Mean_Abs_Gap"):
            assert f"{row[col]:.2f}" in tex

    for _, row in exchanges.iterrows():
        assert str(int(row["Aligned_85"])) in tex
        assert f"{row['S_comp']:.2f}" in tex
        assert f"{row['S_comp_Statutory53']:.2f}" in tex
        assert f"{row['S_resil']:.2f}" in tex
        assert f"{row['Delta_CG_L2']:.4f}" in tex


def test_exchange_summary_and_unocoin_exclusion_sensitivity() -> None:
    summary = pd.read_csv("deliverables/exchange_summary.csv")
    assert "Archive_Status" in summary.columns
    unocoin_status = summary.loc[summary["Exchange"] == "Unocoin", "Archive_Status"].iloc[0]
    assert unocoin_status == "unverifiable – Cloudflare blocked"
    others = summary.loc[summary["Exchange"] != "Unocoin", "Archive_Status"].unique().tolist()
    assert others == ["verified_local_archive"]

    sens = subset_sensitivity(summary, ["Unocoin"])
    assert sens["n_exchanges"] == 6
    assert sens["excluded_exchanges"] == ["Unocoin"]
    assert "Unocoin" not in sens["included_exchanges"]


def test_inter_rater_template_has_coder_hints_and_accepts_symbol_aliases(
    tmp_path: Path,
) -> None:
    template = pd.read_csv(
        "deliverables/inter_rater_template.csv", dtype=str, keep_default_na=False, encoding="utf-8-sig"
    )
    assert "primary_aligned" not in template.columns
    assert {"coding_rule_hint", "mica_dora_ref", "indian_regulatory_mapping"}.issubset(template.columns)
    assert len(template) == 80

    # Verify both '✗' and '(✗)' aliases score without crashing
    sample_t = template.head(4).copy()
    sample_t["second_coder_state"] = ["✓", "(✓)", "(✗)", "✗"]
    t_path = tmp_path / "aliases.csv"
    sample_t.to_csv(t_path, index=False, encoding="utf-8-sig")
    report = score_template(
        t_path,
        Path("deliverables/inter_rater_pairing_key.csv"),
        tmp_path / "alias_report.json",
    )
    assert report["assessable_pairs"] == 4
    assert report["simulated_for_testing"] is False
    assert report["human_validation_status"] == "completed"
