"""Layer 2A (CBOM Scanner) & Layer 2B (Incidents & BCMS-25) API routes."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.config import APP_ENV
from app.models.db_models import CBOMScan, Exchange, Incident
from app.models.schemas import (
    CBOMScanRequest,
    DependencyCBOMRequest,
    IncidentCreateRequest,
)
from app.scanners.cbom_scanner import scan_dependency_file, scan_endpoint_cbom
from app.scanners.incident_tracker import get_bcms_heatmap, ingest_verified_incident
import requests

router = APIRouter(prefix="/api/layer2", tags=["layer2"])


@router.post("/scan-cbom")
def trigger_cbom_scan(req: CBOMScanRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    if APP_ENV == "production" and req.allow_simulated_fallback:
        raise HTTPException(
            status_code=422,
            detail="Simulated telemetry fallback is disabled in production.",
        )
    exchange: Optional[Exchange] = None
    if req.exchange_slug:
        exchange = db.query(Exchange).filter(Exchange.slug == req.exchange_slug).first()
        if not exchange:
            raise HTTPException(status_code=404, detail=f"Exchange '{req.exchange_slug}' not found")
        if req.hostname not in {exchange.api_host, exchange.domain}:
            raise HTTPException(
                status_code=422,
                detail="Hostname must match the selected exchange's registered API host or domain.",
            )
    try:
        res = scan_endpoint_cbom(
            hostname=req.hostname,
            port=req.port,
            allow_simulated_fallback=req.allow_simulated_fallback,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scan_row = CBOMScan(
        exchange_id=exchange.id if exchange else None,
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
    db.add(scan_row)
    db.commit()
    db.refresh(scan_row)

    return {"scan_id": scan_row.id, **res}


@router.post("/scan-dependencies")
def trigger_dependency_cbom_scan(
    req: DependencyCBOMRequest,
) -> Dict[str, Any]:
    """Scan an uploaded dependency manifest without writing it to disk."""
    try:
        return scan_dependency_file(
            filename=req.filename,
            content=req.content,
            use_osv=req.use_osv,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except requests.RequestException as exc:
        raise HTTPException(status_code=502, detail=f"OSV lookup failed: {exc}") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/incidents")
def list_incidents(
    exchange_slug: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    q = db.query(Incident)
    if exchange_slug:
        ex = db.query(Exchange).filter(Exchange.slug == exchange_slug).first()
        if not ex:
            raise HTTPException(status_code=404, detail=f"Exchange '{exchange_slug}' not found")
        q = q.filter(Incident.exchange_id == ex.id)

    incidents = q.order_by(Incident.date.desc()).all()
    out = []
    for inc in incidents:
        out.append({
            "incident_code": inc.incident_code,
            "exchange": inc.exchange.name,
            "exchange_slug": inc.exchange.slug,
            "date": inc.date,
            "category": inc.category,
            "loss_usd_est": inc.loss_usd_est,
            "disruption_hours": inc.disruption_hours,
            "primary_vector": inc.primary_vector,
            "secondary_enabling_factors": inc.secondary_enabling_factors,
            "disclosure_behavior": inc.disclosure_behavior,
            "sources": json.loads(inc.sources_json),
            "onchain_evidence_ref": inc.onchain_evidence_ref,
            "p1_ded": inc.p1_ded,
            "p2_ded": inc.p2_ded,
            "p3_ded": inc.p3_ded,
            "p4_ded": inc.p4_ded,
            "verified": inc.verified,
            "bcms_primary": [m.bcms_id for m in inc.bcms_mappings if m.relevance == "P"],
            "bcms_secondary": [m.bcms_id for m in inc.bcms_mappings if m.relevance == "S"],
        })
    return out


@router.post("/incidents")
def create_verified_incident(
    req: IncidentCreateRequest, db: Session = Depends(get_db)
) -> Dict[str, Any]:
    try:
        inc, deduplicated, msg = ingest_verified_incident(db, req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "incident_code": inc.incident_code,
        "deduplicated": deduplicated,
        "message": msg,
        "sources_count": len(json.loads(inc.sources_json)),
    }


@router.get("/bcms-heatmap")
def bcms_heatmap(db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    return get_bcms_heatmap(db)
