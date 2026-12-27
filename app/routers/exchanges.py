"""Exchange listing and detailed audit profile endpoints."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.analytics.engine import evaluate_exchange_metrics
from app.config import APP_ENV
from app.database import get_db
from app.models.db_models import (
    CBOMScan,
    Exchange,
    ExchangeCriterionScore,
    Incident,
    ZKPAttestation,
)
from app.scanners.tc_analyzer import RED_FLAG_DESCRIPTIONS

router = APIRouter(prefix="/api/exchanges", tags=["exchanges"])


@router.get("")
def list_exchanges(db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    exchanges = db.query(Exchange).order_by(Exchange.id).all()
    return [evaluate_exchange_metrics(db, ex) for ex in exchanges]


@router.get("/{slug}")
def get_exchange_detail(slug: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    ex = db.query(Exchange).filter(Exchange.slug == slug).first()
    if not ex:
        raise HTTPException(status_code=404, detail=f"Exchange '{slug}' not found")

    summary = evaluate_exchange_metrics(db, ex)

    # Layer 1 criterion breakdown + coded red flags
    scores = (
        db.query(ExchangeCriterionScore)
        .filter(ExchangeCriterionScore.exchange_id == ex.id)
        .order_by(ExchangeCriterionScore.criterion_id)
        .all()
    )
    criteria_breakdown = []
    red_flags = []
    for s in scores:
        c = s.criterion
        criteria_breakdown.append({
            "criterion_id": c.id,
            "pillar": c.pillar,
            "sub_category": c.sub_category,
            "criterion_name": c.criterion_name,
            "requirement_type": c.requirement_type,
            "polarity": c.polarity,
            "aligned": s.aligned,
            "symbol": s.symbol,
            "indian_regulatory_mapping": c.indian_regulatory_mapping,
        })
        if s.aligned == 0 and c.id in RED_FLAG_DESCRIPTIONS:
            sev, title = RED_FLAG_DESCRIPTIONS[c.id]
            red_flags.append({
                "criterion_id": c.id,
                "severity": sev,
                "title": title,
                "pillar": c.pillar,
                "source": "Ordekian 85-Criterion Audit",
            })

    # Layer 2B incidents
    incidents = (
        db.query(Incident)
        .filter(Incident.exchange_id == ex.id)
        .order_by(Incident.date.desc())
        .all()
    )
    incident_list = []
    for inc in incidents:
        bcms = [
            {
                "bcms_id": m.bcms_id,
                "relevance": m.relevance,
                "description": m.control.description if m.control else "",
            }
            for m in inc.bcms_mappings
        ]
        incident_list.append({
            "incident_code": inc.incident_code,
            "date": inc.date,
            "category": inc.category,
            "loss_usd_est": inc.loss_usd_est,
            "disruption_hours": inc.disruption_hours,
            "primary_vector": inc.primary_vector,
            "secondary_enabling_factors": inc.secondary_enabling_factors,
            "disclosure_behavior": inc.disclosure_behavior,
            "sources": json.loads(inc.sources_json),
            "p1_ded": inc.p1_ded,
            "p2_ded": inc.p2_ded,
            "p3_ded": inc.p3_ded,
            "p4_ded": inc.p4_ded,
            "bcms_mappings": bcms,
        })

    # Layer 2A latest CBOM
    cbom_query = db.query(CBOMScan).filter(CBOMScan.exchange_id == ex.id)
    if APP_ENV == "production":
        cbom_query = cbom_query.filter(CBOMScan.scan_mode == "live")
    latest_cbom = cbom_query.order_by(
        CBOMScan.scanned_at.desc(), CBOMScan.id.desc()
    ).first()
    cbom_data = None
    if latest_cbom:
        cbom_data = {
            "id": latest_cbom.id,
            "hostname": latest_cbom.hostname,
            "scan_mode": latest_cbom.scan_mode,
            "tls_version": latest_cbom.tls_version,
            "cipher_suite": latest_cbom.cipher_suite,
            "key_exchange": latest_cbom.key_exchange,
            "cert_algorithm": latest_cbom.cert_algorithm,
            "cert_key_bits": latest_cbom.cert_key_bits,
            "quantum_vulnerable": latest_cbom.quantum_vulnerable,
            "tls_deprecated": latest_cbom.tls_deprecated,
            "sunset_status": latest_cbom.sunset_status,
            "safe_harbor_revoked": latest_cbom.safe_harbor_revoked,
            "hsts_enabled": latest_cbom.hsts_enabled,
            "csp_enabled": latest_cbom.csp_enabled,
            "tech_crypto_score": latest_cbom.tech_crypto_score,
            "scanned_at": latest_cbom.scanned_at.isoformat() if latest_cbom.scanned_at else None,
            "cbom": json.loads(latest_cbom.cbom_json),
        }

    # Tier 2 latest ZKP attestation
    latest_zkp = None
    if APP_ENV != "production":
        latest_zkp = (
            db.query(ZKPAttestation)
            .filter(ZKPAttestation.exchange_id == ex.id)
            .order_by(ZKPAttestation.created_at.desc(), ZKPAttestation.id.desc())
            .first()
        )
    zkp_data = None
    if latest_zkp:
        zkp_data = {
            "id": latest_zkp.id,
            "agent_id": latest_zkp.agent_id,
            "scenario_label": latest_zkp.scenario_label,
            "verified": latest_zkp.verified,
            "all_constraints_passed": latest_zkp.all_constraints_passed,
            "internal_cbom_signature": latest_zkp.internal_cbom_signature,
            "checks": json.loads(latest_zkp.constraint_results_json),
            "grounded_score_delta": latest_zkp.grounded_score_delta,
            "created_at": latest_zkp.created_at.isoformat() if latest_zkp.created_at else None,
        }

    return {
        "summary": summary,
        "red_flags": red_flags,
        "criteria_breakdown": criteria_breakdown,
        "incidents": incident_list,
        "latest_cbom": cbom_data,
        "latest_zkp": zkp_data,
    }
