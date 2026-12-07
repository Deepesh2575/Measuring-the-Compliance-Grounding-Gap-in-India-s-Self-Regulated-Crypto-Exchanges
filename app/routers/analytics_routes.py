"""Analytics, ROC/AUC, Algorithmic Sunset, and Liability Attributability routes."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.analytics.engine import compute_portfolio_analytics
from app.database import get_db

router = APIRouter(prefix="/api/analytics", tags=["analytics"])


@router.get("/overview")
def analytics_overview(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return compute_portfolio_analytics(db)


@router.get("/liability")
def liability_and_sunset_report(db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    overview = compute_portfolio_analytics(db)
    return [
        {
            "slug": r["slug"],
            "name": r["name"],
            "claims_force_majeure": r["claims_force_majeure"],
            "revoking_bcms_controls": r["revoking_bcms_controls"],
            "implicated_incidents": r["implicated_incidents"],
            "sunset_status": r["sunset_status"],
            "safe_harbor_active": r["safe_harbor_active"],
            "liability_status": r["liability_status"],
            "total_loss_usd": r["Total_Loss_USD"],
        }
        for r in overview["exchanges"]
    ]
