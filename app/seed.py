"""Seed script preloading the 7 Indian exchanges, 85 MiCA/DORA criteria,
11 verified 2024-2026 incidents, BCMS-01..25 mappings, baseline CBOM scans,
and baseline Tier-2 ZKP attestations into SQLite.
"""

from __future__ import annotations

import csv
import json
import logging
from typing import Dict

from sqlalchemy.orm import Session

from app.config import APP_ENV, DATA_DIR, EXCHANGE_META
from app.database import Base, SessionLocal, engine
from app.models.db_models import (
    BCMSControl,
    CBOMScan,
    Criterion,
    Exchange,
    ExchangeCriterionScore,
    Incident,
    IncidentBCMSMap,
    ZKPAttestation,
)
from app.scanners.cbom_scanner import scan_endpoint_cbom
from app.zkp.internal_agent import (
    derive_grounded_telemetry_inputs,
    run_mock_internal_agent,
    verify_zkp_attestation,
)

logger = logging.getLogger(__name__)

# Verified multi-source URLs for the 11 2024-2026 Indian exchange incidents
INCIDENT_SOURCE_URLS: Dict[str, list[str]] = {
    "INC-01": [
        "https://www.thehindu.com/sci-tech/technology/wazirx-hacked-halts-withdrawals-as-over-230-million-stolen/article68421190.ece",
        "https://www.elliptic.co/insights/235-million-lost-by-wazirx-in-north-korea-linked-breach/",
        "https://en.wikipedia.org/wiki/2024_WazirX_hack",
    ],
    "INC-02": [
        "https://www.thehindu.com/sci-tech/technology/coindcx-hit-by-442-mn-security-breach-founders-say-customer-funds-unaffected-safe/article69835888.ece",
        "https://firecompass.com/coindcx-cryptocurrency-exchange-breach/",
    ],
    "INC-03": [
        "https://decrypt.co/381834/india-coindcx-confirms-16-million-loss-ceo-called-false-alarm",
        "https://bfsi.eletsonline.com/coindcx-15-99-million-usdt-loss-deprecated-wallet-phishing-alert-crypto-exchange-security/",
        "https://www.gadgets360.com/cryptocurrency/news/coindcx-discloses-usd-16-million-loss-after-previously-denying-hack-reports-crypto-scams-hacks-regulations-in-india-fiu-12237851",
    ],
    "INC-04": [
        "https://financefeeds.com/coindcx-temporarily-restricts-futures-trading-to-reduce-only-mode-amid-binance-liquidity-disruption/",
        "https://tradersunion.com/news/cryptocurrency-news/show/4025945-coindcx-futures-trading-restrictions/",
    ],
    "INC-05": [
        "https://www.onebullex.com/news/articles/coindcx-vendor-plotline-breach-exposes-names-emails-bank-names",
        "https://www.coingabbar.com/en/coindcx-plotline-data-breach",
    ],
    "INC-06": [
        "https://bfsi.eletsonline.com/moengage-data-breach-wazirx-zebpay/",
        "https://www.outlookmoney.com/invest/wazirx-zebpay-users-data-exposed-in-moengage-breach-both-say-funds-safe",
    ],
    "INC-07": [
        "https://bfsi.eletsonline.com/moengage-data-breach-wazirx-zebpay/",
        "https://www.outlookmoney.com/invest/wazirx-zebpay-users-data-exposed-in-moengage-breach-both-say-funds-safe",
    ],
    "INC-08": [
        "https://www.scworld.com/brief/unocoin-investigates-potential-exploitation-of-multisignature-wallet-backup-mechanism",
        "https://news.bitcoin.com/featured/unocoin-admits-200k-crypto-loss-warns-of-customer-data-breach/",
    ],
    "INC-09": [
        "https://enforcementdirectorate.gov.in/media/press-release-documents/fec4fc44-8df0-4d87-94cf-c43a3a856165_Press%20release%20%20_5.pdf",
        "https://www.tokenpost.com/news/regulation/78101",
    ],
    "INC-10": [
        "https://www.enforcementdirectorate.gov.in/media/press-release-documents/fe5edd07-d98e-4fbf-9262-279c766439b6_PR_CoinDCX_7.pdf",
        "https://www.tokenpost.com/news/regulation/78101",
    ],
    "INC-11": [
        "https://www.enforcementdirectorate.gov.in/media/press-release-documents/fe5edd07-d98e-4fbf-9262-279c766439b6_PR_CoinDCX_7.pdf",
        "https://www.cryptotimes.io/insights/indias-ed-flagged-%E2%82%B911100-crore-in-crypto-cases-in-2026-but-restrained-only-%E2%82%B96-crore/",
    ],
}


def seed_database(db: Session, force: bool = False) -> Dict[str, int | str]:
    """Populate SQLite with the empirical benchmark dataset if empty (or forced)."""
    if not force and db.query(Exchange).count() > 0:
        return {"status": "already_seeded", "exchanges": db.query(Exchange).count()}

    if force:
        for tbl in (
            ZKPAttestation,
            CBOMScan,
            IncidentBCMSMap,
            Incident,
            BCMSControl,
            ExchangeCriterionScore,
            Criterion,
            Exchange,
        ):
            db.query(tbl).delete()
        db.commit()

    # 1. Exchanges
    ex_by_name: Dict[str, Exchange] = {}
    for meta in EXCHANGE_META:
        ex = Exchange(**meta)
        db.add(ex)
        db.flush()
        ex_by_name[ex.name] = ex

    # 2. 85 Criteria (Ordekian et al. 2025)
    with open(DATA_DIR / "ordekian_85_criteria.csv", "r", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            db.add(
                Criterion(
                    id=row["criterion_id"],
                    pillar=row["pillar"],
                    sub_category=row["sub_category"],
                    criterion_name=row["criterion_name"],
                    mica_dora_ref=row["mica_dora_ref"],
                    requirement_type=row["requirement_type"],
                    polarity=row["polarity"],
                    indian_regulatory_mapping=row["indian_regulatory_mapping"],
                )
            )
    db.flush()

    # 3. Layer 1 Exchange Criterion Scores
    with open(DATA_DIR / "layer1_exchange_scores.csv", "r", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            cid = row["criterion_id"]
            for ex_name, ex_obj in ex_by_name.items():
                db.add(
                    ExchangeCriterionScore(
                        exchange_id=ex_obj.id,
                        criterion_id=cid,
                        aligned=int(row[ex_name]),
                        symbol=row[f"{ex_name}_symbol"],
                    )
                )

    # 4. Incidents (2024-2026)
    inc_by_code: Dict[str, Incident] = {}
    with open(DATA_DIR / "layer2_incidents_2024_2026.csv", "r", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            code = row["incident_id"]
            ex_obj = ex_by_name[row["exchange"]]
            sources = INCIDENT_SOURCE_URLS.get(
                code,
                [s.strip() for s in row["sources_verified"].split(";") if s.strip()],
            )
            inc = Incident(
                incident_code=code,
                exchange_id=ex_obj.id,
                date=row["date"],
                category=row["category"],
                loss_usd_est=float(row["loss_usd_est"]),
                disruption_hours=float(row["disruption_hours"]),
                primary_vector=row["primary_vector"],
                secondary_enabling_factors=row["secondary_enabling_factors"],
                disclosure_behavior=row["disclosure_behavior"],
                sources_json=json.dumps(sources),
                onchain_evidence_ref=f"chain-ref-{code.lower()}" if float(row["loss_usd_est"]) > 0 else "",
                p1_ded=float(row["p1_ded"]),
                p2_ded=float(row["p2_ded"]),
                p3_ded=float(row["p3_ded"]),
                p4_ded=float(row["p4_ded"]),
                verified=True,
            )
            db.add(inc)
            db.flush()
            inc_by_code[code] = inc

    # 5. BCMS-25 Controls & Incident Mappings
    with open(DATA_DIR / "bcms_25_controls_mapping.csv", "r", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            bcms_id = row["bcms_id"]
            db.add(
                BCMSControl(
                    id=bcms_id,
                    domain=row["domain"],
                    description=row["description"],
                )
            )
            db.flush()
            for inc_code, inc_obj in inc_by_code.items():
                rel = row.get(inc_code, "-").strip()
                if rel in ("P", "S"):
                    db.add(
                        IncidentBCMSMap(
                            incident_id=inc_obj.id,
                            bcms_id=bcms_id,
                            relevance=rel,
                        )
                    )

    if APP_ENV != "production":
        cbom_by_ex_id: Dict[int, dict] = {}
        for ex_obj in ex_by_name.values():
            res = scan_endpoint_cbom(
                ex_obj.api_host, allow_simulated_fallback=True, timeout=4.0
            )
            cbom_by_ex_id[ex_obj.id] = res
            db.add(
                CBOMScan(
                    exchange_id=ex_obj.id,
                    hostname=res["hostname"],
                    scan_mode=res["scan_mode"],
                    tls_version=res["tls_version"],
                    cipher_suite=res["cipher_suite"],
                    key_exchange=res["key_exchange"],
                    cert_algorithm=res["cert_algorithm"],
                    cert_key_bits=res["cert_key_bits"],
                    quantum_vulnerable=res["quantum_vulnerable"],
                    tls_deprecated=res["tls_deprecated"],
                    sunset_status=res["sunset_status"],
                    safe_harbor_revoked=res["safe_harbor_revoked"],
                    hsts_enabled=res["hsts_enabled"],
                    csp_enabled=res["csp_enabled"],
                    tech_crypto_score=res["tech_crypto_score"],
                    cbom_json=json.dumps(res["cbom"]),
                )
            )

        db.flush()
        bcms_primary_by_inc: Dict[int, set[str]] = {}
        for mapping in db.query(IncidentBCMSMap).filter(
            IncidentBCMSMap.relevance == "P"
        ).all():
            bcms_primary_by_inc.setdefault(mapping.incident_id, set()).add(
                mapping.bcms_id
            )

        for ex_obj in ex_by_name.values():
            ex_incidents = db.query(Incident).filter(
                Incident.exchange_id == ex_obj.id
            ).all()
            grounded = derive_grounded_telemetry_inputs(
                exchange_slug=ex_obj.slug,
                live_cbom_res=cbom_by_ex_id[ex_obj.id],
                incidents=ex_incidents,
                bcms_primary_by_inc=bcms_primary_by_inc,
            )
            bundle = run_mock_internal_agent(**grounded)
            ver = verify_zkp_attestation(
                agent_id=bundle["agent_id"],
                internal_cbom=bundle["internal_cbom"],
                internal_cbom_signature=bundle["internal_cbom_signature"],
                commitments=bundle["commitments"],
                proofs=bundle["proofs"],
            )
            db.add(
                ZKPAttestation(
                    exchange_id=ex_obj.id,
                    agent_id=bundle["agent_id"],
                    scenario_label=grounded["scenario_label"],
                    verified=ver["verified"],
                    all_constraints_passed=ver["all_constraints_passed"],
                    internal_cbom_signature=bundle["internal_cbom_signature"],
                    commitment_bundle_json=json.dumps(bundle["commitments"]),
                    proof_bundle_json=json.dumps(bundle["proofs"]),
                    constraint_results_json=json.dumps(ver["checks"]),
                    grounded_score_delta=ver["grounded_score_delta"],
                )
            )
    else:
        logger.info(
            "Production seed loaded CSV research data only; synthetic CBOM/ZKP baselines are disabled."
        )

    db.commit()
    return {
        "status": "seeded",
        "exchanges": len(ex_by_name),
        "criteria": db.query(Criterion).count(),
        "incidents": len(inc_by_code),
        "bcms_controls": db.query(BCMSControl).count(),
    }


def main() -> None:
    """Create the schema and seed the database without replacing existing records."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        res = seed_database(db, force=False)
        logger.info("CryptoGuard Audit seed complete: %s", res)
    finally:
        db.close()


if __name__ == "__main__":
    main()
