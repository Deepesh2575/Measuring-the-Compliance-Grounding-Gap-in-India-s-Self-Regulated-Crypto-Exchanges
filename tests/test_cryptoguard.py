"""Comprehensive unit & integration tests for CryptoGuard Audit."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.analytics.engine import compute_portfolio_analytics
from app.database import Base, get_db
from app.main import app
from app.models.schemas import IncidentCreateRequest
from app.scanners.cbom_scanner import CYCLONEDX_16_CBOM_SCHEMA, scan_endpoint_cbom
from app.scanners.incident_tracker import ingest_verified_incident
from app.scanners.tc_analyzer import analyze_policy_text
from app.seed import seed_database
from app.zkp.internal_agent import run_mock_internal_agent, verify_zkp_attestation


@pytest.fixture(scope="module")
def db_session(tmp_path_factory):
    db_file = tmp_path_factory.mktemp("db") / "test_cryptoguard.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    session = TestingSession()
    seed_database(session, force=True)
    yield session
    session.close()


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_file = tmp_path_factory.mktemp("api_db") / "test_api.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    s = TestingSession()
    seed_database(s, force=True)
    s.close()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()


def test_seed_and_analytics_metrics(db_session):
    overview = compute_portfolio_analytics(db_session)
    assert overview["sample_size_exchanges"] == 7
    assert overview["total_incidents"] == 11
    assert overview["mean_S_comp"] == pytest.approx(51.43, abs=0.1)
    assert overview["mean_S_resil"] == pytest.approx(75.89, abs=0.1)
    assert overview["mean_Delta_CG_Scalar"] == pytest.approx(0.3035, abs=0.005)
    assert overview["mean_Delta_CG_L2"] == pytest.approx(0.4913, abs=0.005)
    assert overview["M_audit"] == pytest.approx(0.6620, abs=0.005)
    assert overview["FCR"]["fcr_exact"] == pytest.approx(2.5000, abs=0.01)
    assert overview["FCR"]["fcr_smoothed"] == pytest.approx(2.0000, abs=0.01)
    assert overview["roc"]["grounded_auc"] > overview["roc"]["paper_auc"]


def test_liability_attributability_override(db_session):
    overview = compute_portfolio_analytics(db_session)
    by_slug = {e["slug"]: e for e in overview["exchanges"]}

    assert by_slug["wazirx"]["liability_status"] == "Attributable to Exchange (Safe Harbor Revoked)"
    assert by_slug["wazirx"]["safe_harbor_active"] is False
    assert "BCMS-05" in by_slug["wazirx"]["revoking_bcms_controls"]
    assert "BCMS-16" in by_slug["wazirx"]["revoking_bcms_controls"]

    assert by_slug["coindcx"]["liability_status"] == "Attributable to Exchange (Safe Harbor Revoked)"
    assert "BCMS-04" in by_slug["coindcx"]["revoking_bcms_controls"]

    assert by_slug["coinswitch"]["safe_harbor_active"] is True


def test_cbom_cyclonedx_16_schema_and_sunset(monkeypatch: pytest.MonkeyPatch):
    import app.scanners.cbom_scanner as cbom_module

    def _offline_socket(*args, **kwargs):
        raise OSError("Simulated offline network for deterministic CBOM fallback test")

    monkeypatch.setattr(cbom_module.socket, "create_connection", _offline_socket)

    res_legacy = scan_endpoint_cbom("api.unocoin.com", allow_simulated_fallback=True, timeout=0.01)
    jsonschema.validate(instance=res_legacy["cbom"], schema=CYCLONEDX_16_CBOM_SCHEMA)
    assert res_legacy["scan_mode"] == "simulated_fallback"
    assert res_legacy["cbom"]["bomFormat"] == "CycloneDX"
    assert res_legacy["cbom"]["specVersion"] == "1.6"
    assert res_legacy["tls_deprecated"] is True
    assert res_legacy["quantum_vulnerable"] is True
    assert res_legacy["safe_harbor_revoked"] is True

    res_pqc = scan_endpoint_cbom("api-trading.coinswitch.co", allow_simulated_fallback=True, timeout=0.01)
    jsonschema.validate(instance=res_pqc["cbom"], schema=CYCLONEDX_16_CBOM_SCHEMA)
    assert res_pqc["scan_mode"] == "simulated_fallback"
    assert res_pqc["tls_deprecated"] is False
    assert res_pqc["quantum_vulnerable"] is False
    assert res_pqc["safe_harbor_revoked"] is False


def test_layer1_tc_analyzer_extracts_red_flags(db_session):
    from app.models.db_models import Criterion

    criteria = [
        {
            "id": c.id,
            "pillar": c.pillar,
            "sub_category": c.sub_category,
            "criterion_name": c.criterion_name,
            "requirement_type": c.requirement_type,
            "polarity": c.polarity,
            "indian_regulatory_mapping": c.indian_regulatory_mapping,
        }
        for c in db_session.query(Criterion).order_by(Criterion.id).all()
    ]
    sample_tc = (
        "Example Exchange Pvt. Ltd. (FIU-IND registered reporting entity under PMLA) "
        "maintains its registered office in Bengaluru 560001 under the laws of India. "
        "User funds are held in an omnibus wallet without per-user on-chain segregation. "
        "There is no deposit insurance. Under our Force Majeure clause, cyberattacks, "
        "hacks, and third-party breaches excuse performance, and we are not liable for "
        "any hacking theft or unauthorized access. We may freeze or withhold your funds "
        "at our sole discretion."
    )
    res = analyze_policy_text(sample_tc, criteria)
    assert 0.0 <= res["s_comp"] <= 100.0
    flag_ids = {f["criterion_id"] for f in res["red_flags"]}
    assert "ORD-37" in flag_ids  # Force majeure cyberattack
    assert "ORD-20" in flag_ids  # Omnibus pooling
    assert "ORD-35" in flag_ids  # Hacking liability disclaimer


def test_zkp_pass_fail_and_zero_leakage():
    # Compliant case: key age 137 <= 180, cold storage 94.7% >= 90%
    compliant = run_mock_internal_agent(
        exchange_slug="coindcx",
        max_key_age_days=137,
        deposit_sweep_active=True,
        cold_storage_pct=94.7,
        saas_pii_tokenized=True,
        ebpf_tls13_enforced=True,
    )
    # Ensure raw secret numbers are NOT leaked in CBOM properties or auditor summary
    cbom_components_str = json.dumps(compliant["internal_cbom"]["components"])
    auditor_str = json.dumps(compliant["auditor_visible_summary"])
    assert "94.7" not in cbom_components_str
    assert "94.7" not in auditor_str
    assert "137" not in auditor_str
    assert "[ZK-COMMITTED]" in cbom_components_str

    ver_ok = verify_zkp_attestation(
        agent_id=compliant["agent_id"],
        internal_cbom=compliant["internal_cbom"],
        internal_cbom_signature=compliant["internal_cbom_signature"],
        commitments=compliant["commitments"],
        proofs=compliant["proofs"],
    )
    assert ver_ok["verified"] is True
    assert ver_ok["all_constraints_passed"] is True
    assert ver_ok["grounded_score_delta"] > 0

    # Non-compliant 8-year-old backup key (2920 days > 180)
    non_compliant = run_mock_internal_agent(
        exchange_slug="unocoin",
        max_key_age_days=2920,
        deposit_sweep_active=True,
        cold_storage_pct=88.0,
        saas_pii_tokenized=True,
        ebpf_tls13_enforced=False,
    )
    ver_fail = verify_zkp_attestation(
        agent_id=non_compliant["agent_id"],
        internal_cbom=non_compliant["internal_cbom"],
        internal_cbom_signature=non_compliant["internal_cbom_signature"],
        commitments=non_compliant["commitments"],
        proofs=non_compliant["proofs"],
    )
    assert ver_fail["verified"] is False
    assert ver_fail["checks"]["max_backup_key_age_days"] is False
    assert ver_fail["checks"]["cold_storage_pct_x10"] is False
    assert ver_fail["checks"]["ebpf_tls13_enforced"] is False

    # Tampered proof rejection
    tampered = run_mock_internal_agent(
        exchange_slug="coindcx",
        max_key_age_days=95,
        tamper_proof=True,
    )
    ver_tamper = verify_zkp_attestation(
        agent_id=tampered["agent_id"],
        internal_cbom=tampered["internal_cbom"],
        internal_cbom_signature=tampered["internal_cbom_signature"],
        commitments=tampered["commitments"],
        proofs=tampered["proofs"],
    )
    assert ver_tamper["verified"] is False
    assert ver_tamper["checks"]["max_backup_key_age_days"] is False


def test_incident_multisource_and_deduplication(db_session):
    with pytest.raises(ValueError):
        IncidentCreateRequest(
            exchange_slug="coindcx",
            date="2026-11-25",
            category="API Outage",
            primary_vector="Single source only",
            source_urls=["https://example.com/1"],
        )

    with pytest.raises(ValueError):
        IncidentCreateRequest(
            exchange_slug="coindcx",
            date="2026-11-25",
            category="API Outage",
            primary_vector="Same domain twice",
            source_urls=["https://example.com/1", "https://example.com/2"],
        )

    # Deduplicate against existing WazirX INC-01 within +-7 days
    dup_req = IncidentCreateRequest(
        exchange_slug="wazirx",
        date="2024-07-20",
        category="Custody / Multisig Exploit",
        primary_vector="Duplicate report of Safe multisig breach",
        source_urls=["https://reuters.com/wazirx-hack", "https://coindesk.com/wazirx-hack"],
        bcms_primary=["BCMS-05"],
    )
    inc, deduplicated, _msg = ingest_verified_incident(db_session, dup_req)
    assert deduplicated is True
    assert inc.incident_code == "INC-01"


def test_fastapi_endpoints(client):
    assert client.get("/api/health").status_code == 200
    assert client.get("/").status_code == 200

    ex_resp = client.get("/api/exchanges")
    assert ex_resp.status_code == 200
    assert len(ex_resp.json()) == 7

    ov_resp = client.get("/api/analytics/overview")
    assert ov_resp.status_code == 200
    assert "M_audit" in ov_resp.json()

    cbom_resp = client.post(
        "/api/layer2/scan-cbom",
        json={"hostname": "api.coindcx.com", "exchange_slug": "coindcx", "allow_simulated_fallback": True},
    )
    assert cbom_resp.status_code == 200
    assert cbom_resp.json()["cbom"]["specVersion"] == "1.6"

    zkp_resp = client.post(
        "/api/zkp/simulate?auto_verify=true&persist=true",
        json={"exchange_slug": "coindcx", "max_key_age_days": 80, "cold_storage_pct": 95.0},
    )
    assert zkp_resp.status_code == 200
    assert zkp_resp.json()["verification"]["verified"] is True
