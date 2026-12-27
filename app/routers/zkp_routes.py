"""Tier 2 Zero-Knowledge Attestation Simulator & Verifier routes."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.analytics.engine import evaluate_exchange_metrics
from app.config import APP_ENV
from app.database import get_db
from app.models.db_models import Exchange, ZKPAttestation
from app.models.schemas import ZKPSimulateRequest, ZKPVerifyRequest
from app.zkp.internal_agent import run_mock_internal_agent, verify_zkp_attestation
from app.zkp.legacy_key_demo import run_legacy_key_verification_demo

router = APIRouter(prefix="/api/zkp", tags=["zkp"])


@router.post("/simulate")
def simulate_internal_agent_and_zkp(
    req: ZKPSimulateRequest,
    auto_verify: bool = Query(default=True),
    persist: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if APP_ENV == "production" and persist:
        raise HTTPException(
            status_code=409,
            detail="Pedagogical simulation results cannot be persisted in production.",
        )
    ex = db.query(Exchange).filter(Exchange.slug == req.exchange_slug).first()
    if not ex:
        raise HTTPException(status_code=404, detail=f"Exchange '{req.exchange_slug}' not found")

    bundle = run_mock_internal_agent(
        exchange_slug=req.exchange_slug,
        max_key_age_days=req.max_key_age_days,
        deposit_sweep_active=req.deposit_sweep_active,
        cold_storage_pct=req.cold_storage_pct,
        saas_pii_tokenized=req.saas_pii_tokenized,
        ebpf_tls13_enforced=req.ebpf_tls13_enforced,
        scenario_label=req.scenario_label,
        tamper_proof=req.tamper_proof,
    )

    verification = None
    updated_metrics = None
    if auto_verify:
        verification = verify_zkp_attestation(
            agent_id=bundle["agent_id"],
            internal_cbom=bundle["internal_cbom"],
            internal_cbom_signature=bundle["internal_cbom_signature"],
            commitments=bundle["commitments"],
            proofs=bundle["proofs"],
        )
        if persist:
            att = ZKPAttestation(
                exchange_id=ex.id,
                agent_id=bundle["agent_id"],
                scenario_label=req.scenario_label,
                verified=verification["verified"],
                all_constraints_passed=verification["all_constraints_passed"],
                internal_cbom_signature=bundle["internal_cbom_signature"],
                commitment_bundle_json=json.dumps(bundle["commitments"]),
                proof_bundle_json=json.dumps(bundle["proofs"]),
                constraint_results_json=json.dumps(verification["checks"]),
                grounded_score_delta=verification["grounded_score_delta"],
            )
            db.add(att)
            db.commit()
            updated_metrics = evaluate_exchange_metrics(db, ex)

    return {
        "disclaimer": (
            "Pedagogical cryptographic simulation only; this is not an exchange custody system "
            "or evidence of an exchange's actual controls."
        ),
        "pedagogical_legacy_key_demo": run_legacy_key_verification_demo(),
        "prover_bundle": bundle,
        "verification": verification,
        "updated_exchange_metrics": updated_metrics,
    }


@router.post("/verify")
def verify_zkp_bundle(req: ZKPVerifyRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    if APP_ENV == "production" and req.persist:
        raise HTTPException(
            status_code=409,
            detail="Pedagogical simulation results cannot be persisted in production.",
        )
    ex = db.query(Exchange).filter(Exchange.slug == req.exchange_slug).first()
    if not ex:
        raise HTTPException(status_code=404, detail=f"Exchange '{req.exchange_slug}' not found")

    verification = verify_zkp_attestation(
        agent_id=req.agent_id,
        internal_cbom=req.internal_cbom,
        internal_cbom_signature=req.internal_cbom_signature,
        commitments=req.commitments,
        proofs=req.proofs,
    )

    if req.persist:
        att = ZKPAttestation(
            exchange_id=ex.id,
            agent_id=req.agent_id,
            scenario_label=req.scenario_label,
            verified=verification["verified"],
            all_constraints_passed=verification["all_constraints_passed"],
            internal_cbom_signature=req.internal_cbom_signature,
            commitment_bundle_json=json.dumps(req.commitments),
            proof_bundle_json=json.dumps(req.proofs),
            constraint_results_json=json.dumps(verification["checks"]),
            grounded_score_delta=verification["grounded_score_delta"],
        )
        db.add(att)
        db.commit()

    updated_metrics = evaluate_exchange_metrics(db, ex)
    return {
        "verification": verification,
        "updated_exchange_metrics": updated_metrics,
    }


@router.get("/history/{slug}")
def zkp_history(slug: str, db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    if APP_ENV == "production":
        raise HTTPException(
            status_code=503,
            detail="No production custody-attestation source is configured.",
        )
    ex = db.query(Exchange).filter(Exchange.slug == slug).first()
    if not ex:
        raise HTTPException(status_code=404, detail=f"Exchange '{slug}' not found")
    rows = (
        db.query(ZKPAttestation)
        .filter(ZKPAttestation.exchange_id == ex.id)
        .order_by(ZKPAttestation.created_at.desc(), ZKPAttestation.id.desc())
        .limit(20)
        .all()
    )
    return [
        {
            "id": r.id,
            "agent_id": r.agent_id,
            "scenario_label": r.scenario_label,
            "verified": r.verified,
            "all_constraints_passed": r.all_constraints_passed,
            "checks": json.loads(r.constraint_results_json),
            "grounded_score_delta": r.grounded_score_delta,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
