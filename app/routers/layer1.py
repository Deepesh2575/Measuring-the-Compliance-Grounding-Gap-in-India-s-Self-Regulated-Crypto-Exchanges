"""Layer 1 API routes: 85-Criteria MiCA/DORA T&C & Policy Analyzer."""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session
import requests

from app.config import DATA_DIR
from app.database import get_db
from app.models.db_models import Criterion, Exchange, PolicyAnalysisRun
from app.models.schemas import TCAnalyzeRequest
from app.scanners.tc_analyzer import analyze_policy_text, fetch_policy_text_from_url

router = APIRouter(prefix="/api/layer1", tags=["layer1"])
logger = logging.getLogger(__name__)


@router.get("/criteria")
def list_criteria(db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    rows = db.query(Criterion).order_by(Criterion.id).all()
    return [
        {
            "id": r.id,
            "pillar": r.pillar,
            "sub_category": r.sub_category,
            "criterion_name": r.criterion_name,
            "mica_dora_ref": r.mica_dora_ref,
            "requirement_type": r.requirement_type,
            "polarity": r.polarity,
            "indian_regulatory_mapping": r.indian_regulatory_mapping,
        }
        for r in rows
    ]


@router.get("/samples/{slug}")
def load_archived_doc_sample(slug: str) -> Dict[str, Any]:
    """Load archived T&C/security sample from data/layer1_docs for demo analysis."""
    mapping = {
        "coindcx": ["coindcx_security.txt", "coindcx_terms.txt"],
        "wazirx": ["wazirx_terms.txt"],
        "zebpay": ["zebpay_security.txt", "zebpay_legal.txt"],
        "coinswitch": ["coinswitch_terms.txt", "coinswitch_security.txt"],
        "mudrex": ["mudrex_terms.txt"],
        "delta-exchange-india": ["delta_terms.txt"],
    }
    files = mapping.get(slug)
    if not files:
        raise HTTPException(status_code=404, detail=f"No archived document sample for '{slug}'")
    chunks = []
    for fname in files:
        fpath = DATA_DIR / "layer1_docs" / fname
        if fpath.exists():
            chunks.append(fpath.read_text(encoding="utf-8", errors="ignore")[:18000])
    combined = "\n\n".join(chunks).strip()
    if not combined:
        raise HTTPException(status_code=404, detail="Archived text files empty")
    return {"slug": slug, "files": files, "text": combined}


@router.post("/analyze")
def analyze_tc(req: TCAnalyzeRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    raw_text = (req.text or "").strip()
    source_label = req.source_label
    if not raw_text and req.url:
        try:
            raw_text = fetch_policy_text_from_url(req.url)
            source_label = req.url
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except requests.RequestException as exc:
            logger.warning("Policy URL fetch failed for %s: %s", req.url, exc)
            raise HTTPException(status_code=502, detail="Failed to fetch public policy URL.") from exc

    if not raw_text:
        raise HTTPException(status_code=400, detail="Provide either 'text' or 'url'.")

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
        for c in db.query(Criterion).order_by(Criterion.id).all()
    ]
    if not criteria:
        raise HTTPException(status_code=500, detail="Criteria catalog not initialized")

    try:
        analysis = analyze_policy_text(raw_text, criteria)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    exchange_id: Optional[int] = None
    if req.exchange_slug:
        exchange = db.query(Exchange).filter(Exchange.slug == req.exchange_slug).first()
        if not exchange:
            raise HTTPException(status_code=404, detail=f"Exchange '{req.exchange_slug}' not found")
        exchange_id = exchange.id

    if req.persist:
        run = PolicyAnalysisRun(
            exchange_id=exchange_id,
            source_label=source_label,
            s_comp=analysis["s_comp"],
            p1_score=analysis["pillar_scores"]["P1"],
            p2_score=analysis["pillar_scores"]["P2"],
            p3_score=analysis["pillar_scores"]["P3"],
            p4_score=analysis["pillar_scores"]["P4"],
            red_flags_json=json.dumps(analysis["red_flags"]),
            criteria_results_json=json.dumps(analysis["criteria_results"]),
        )
        db.add(run)
        db.commit()

    return {
        "source_label": source_label,
        **analysis,
    }


@router.post("/analyze-upload")
async def analyze_tc_upload(
    file: UploadFile = File(...),
    exchange_slug: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    raw_bytes = await file.read()
    if len(raw_bytes) > 1_000_000:
        raise HTTPException(status_code=413, detail="Uploaded policy exceeds the 1 MB limit.")
    text = raw_bytes.decode("utf-8", errors="ignore")
    req = TCAnalyzeRequest(
        exchange_slug=exchange_slug,
        source_label=file.filename or "uploaded_policy.txt",
        text=text,
        persist=False,
    )
    return analyze_tc(req, db)
