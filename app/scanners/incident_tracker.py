"""Layer 2B: Multi-Source Incident & BCMS-25 Tracker.

Enforces >= 2 independent source URLs for incident verification, deduplicates
events by venue + +/-7-day date window + category/on-chain evidence, maps root
causes to BCMS-01 through BCMS-25, and computes Grounded Operational Resilience
Score (S_resil, 0-100).
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.db_models import BCMSControl, Exchange, Incident, IncidentBCMSMap
from app.models.schemas import IncidentCreateRequest


def compute_exchange_resilience(incidents: List[Incident]) -> Dict[str, float]:
    """Compute pillar-level and overall S_resil (0-100) matching the empirical audit model."""
    p1 = max(0.0, 100.0 - sum(i.p1_ded for i in incidents if i.verified))
    p2 = max(0.0, 100.0 - sum(i.p2_ded for i in incidents if i.verified))
    p3 = max(0.0, 100.0 - sum(i.p3_ded for i in incidents if i.verified))
    p4 = max(0.0, 100.0 - sum(i.p4_ded for i in incidents if i.verified))
    s_resil = (p1 + p2 + p3 + p4) / 4.0
    return {
        "S_resil_P1": round(p1, 2),
        "S_resil_P2": round(p2, 2),
        "S_resil_P3": round(p3, 2),
        "S_resil_P4": round(p4, 2),
        "S_resil": round(s_resil, 2),
    }


def find_duplicate_incident(
    db: Session,
    exchange_id: int,
    date_str: str,
    category: str,
    onchain_ref: str = "",
    window_days: int = 7,
) -> Optional[Incident]:
    """Detect duplicate incident by venue + date window (+/-7 days) and category/on-chain ref."""
    target_dt = datetime.strptime(date_str, "%Y-%m-%d")
    candidates = db.query(Incident).filter(Incident.exchange_id == exchange_id).all()
    cat_norm = category.strip().lower()
    ref_norm = onchain_ref.strip().lower()

    for cand in candidates:
        try:
            cand_dt = datetime.strptime(cand.date, "%Y-%m-%d")
        except ValueError:
            continue
        if abs((target_dt - cand_dt).days) <= window_days:
            if ref_norm and cand.onchain_evidence_ref and ref_norm == cand.onchain_evidence_ref.strip().lower():
                return cand
            if cat_norm == cand.category.strip().lower() or (
                cat_norm.split("/")[0].strip() in cand.category.strip().lower()
            ):
                return cand
    return None


def ingest_verified_incident(
    db: Session,
    req: IncidentCreateRequest,
) -> Tuple[Incident, bool, str]:
    """Ingest a multi-source verified incident with automatic deduplication & BCMS mapping.

    Returns (incident, deduplicated, message).
    """
    exchange = db.query(Exchange).filter(Exchange.slug == req.exchange_slug).first()
    if not exchange:
        raise ValueError(f"Unknown exchange slug: {req.exchange_slug}")

    dup = find_duplicate_incident(
        db,
        exchange_id=exchange.id,
        date_str=req.date,
        category=req.category,
        onchain_ref=req.onchain_evidence_ref,
    )
    if dup is not None:
        # Merge any new independent source URLs into the existing verified record
        existing_sources = json.loads(dup.sources_json)
        merged = list(dict.fromkeys(existing_sources + req.source_urls))
        dup.sources_json = json.dumps(merged)
        db.commit()
        db.refresh(dup)
        return dup, True, f"Deduplicated against existing incident {dup.incident_code} ({dup.date}); merged sources."

    existing_count = db.query(Incident).count()
    code = f"INC-{existing_count + 1:02d}"
    while db.query(Incident).filter(Incident.incident_code == code).first():
        existing_count += 1
        code = f"INC-{existing_count + 1:02d}"

    inc = Incident(
        incident_code=code,
        exchange_id=exchange.id,
        date=req.date,
        category=req.category,
        loss_usd_est=req.loss_usd_est,
        disruption_hours=req.disruption_hours,
        primary_vector=req.primary_vector,
        secondary_enabling_factors=req.secondary_enabling_factors,
        disclosure_behavior=req.disclosure_behavior,
        sources_json=json.dumps(req.source_urls),
        onchain_evidence_ref=req.onchain_evidence_ref,
        p1_ded=req.p1_ded,
        p2_ded=req.p2_ded,
        p3_ded=req.p3_ded,
        p4_ded=req.p4_ded,
        verified=True,
    )
    db.add(inc)
    db.flush()

    valid_controls = {c.id for c in db.query(BCMSControl).all()}
    seen_bcms = set()
    for bcms_id in req.bcms_primary:
        cid = bcms_id.strip().upper()
        if cid in valid_controls and cid not in seen_bcms:
            db.add(IncidentBCMSMap(incident_id=inc.id, bcms_id=cid, relevance="P"))
            seen_bcms.add(cid)
    for bcms_id in req.bcms_secondary:
        cid = bcms_id.strip().upper()
        if cid in valid_controls and cid not in seen_bcms:
            db.add(IncidentBCMSMap(incident_id=inc.id, bcms_id=cid, relevance="S"))
            seen_bcms.add(cid)

    db.commit()
    db.refresh(inc)
    return inc, False, f"Ingested verified incident {inc.incident_code} with {len(req.source_urls)} independent sources."


def get_bcms_heatmap(db: Session) -> List[Dict[str, Any]]:
    """Return BCMS-01..25 matrix across exchanges and incidents."""
    controls = db.query(BCMSControl).order_by(BCMSControl.id).all()
    exchanges = db.query(Exchange).order_by(Exchange.id).all()
    mappings = db.query(IncidentBCMSMap).all()
    incidents = {i.id: i for i in db.query(Incident).all()}

    # Build lookup: (bcms_id, exchange_id) -> {"primary": int, "secondary": int}
    ex_counts: Dict[Tuple[str, int], Dict[str, int]] = {}
    ctrl_totals: Dict[str, Dict[str, int]] = {
        c.id: {"primary": 0, "secondary": 0} for c in controls
    }
    for m in mappings:
        inc = incidents.get(m.incident_id)
        if not inc or not inc.verified:
            continue
        key = (m.bcms_id, inc.exchange_id)
        if key not in ex_counts:
            ex_counts[key] = {"primary": 0, "secondary": 0}
        if m.relevance == "P":
            ex_counts[key]["primary"] += 1
            ctrl_totals[m.bcms_id]["primary"] += 1
        else:
            ex_counts[key]["secondary"] += 1
            ctrl_totals[m.bcms_id]["secondary"] += 1

    rows: List[Dict[str, Any]] = []
    for c in controls:
        per_ex = {}
        for ex in exchanges:
            cnt = ex_counts.get((c.id, ex.id), {"primary": 0, "secondary": 0})
            per_ex[ex.slug] = {
                "name": ex.name,
                "primary": cnt["primary"],
                "secondary": cnt["secondary"],
                "status": "P" if cnt["primary"] > 0 else ("S" if cnt["secondary"] > 0 else "-"),
            }
        rows.append({
            "bcms_id": c.id,
            "domain": c.domain,
            "description": c.description,
            "primary_count": ctrl_totals[c.id]["primary"],
            "secondary_count": ctrl_totals[c.id]["secondary"],
            "total_implicated": ctrl_totals[c.id]["primary"] + ctrl_totals[c.id]["secondary"],
            "by_exchange": per_ex,
        })
    return rows
