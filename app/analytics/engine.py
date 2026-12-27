"""Module 5: Analytics, Algorithmic Sunset & Liability Attributability Engine.

Computes:
  - Per-exchange S_comp (Layer 1) and S_resil (Layer 2 + Tier 2 ZKP adjustment)
  - Compliance-Grounding Gap: Delta_CG_Scalar = |S_comp - S_resil|/100 & Delta_CG_L2
  - Audit Masking Index: M_audit = H(S | C) / H(S)
  - False Confidence Ratio: FCR = P(C=1 | vulnerable) / P(C=1 | resilient)
  - ROC / AUC comparing Paper Checklist vs. CBOM+BCMS Grounded Detection
  - Algorithmic Sunset & Liability Attributability Check (Safe Harbor Override)
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import numpy as np
from sklearn.metrics import roc_auc_score, roc_curve
from sqlalchemy.orm import Session

from app.config import APP_ENV, PILLARS, SAFE_HARBOR_REVOKING_BCMS
from app.models.db_models import (
    CBOMScan,
    Exchange,
    ExchangeCriterionScore,
    Incident,
    IncidentBCMSMap,
    ZKPAttestation,
)
from app.scanners.incident_tracker import compute_exchange_resilience


def binary_entropy(arr: np.ndarray) -> float:
    """Compute Shannon entropy H(X) in bits."""
    if len(arr) == 0:
        return 0.0
    _, counts = np.unique(arr, return_counts=True)
    probs = counts / counts.sum()
    return float(-np.sum(probs * np.log2(probs)))


def compute_audit_masking_index(s_vec: np.ndarray, c_vec: np.ndarray) -> Dict[str, float]:
    """Compute H(S), H(S|C), I(S;C), and M_audit = H(S|C) / H(S)."""
    h_s = binary_entropy(s_vec)
    if h_s == 0.0:
        return {"H_S_bits": 0.0, "H_S_given_C_bits": 0.0, "I_SC_bits": 0.0, "M_audit": 1.0}
    n = len(s_vec)
    h_sc = 0.0
    for c_val in np.unique(c_vec):
        mask = c_vec == c_val
        p_c = float(mask.sum()) / n
        h_sc += p_c * binary_entropy(s_vec[mask])
    i_sc = max(0.0, h_s - h_sc)
    m_audit = h_sc / h_s
    return {
        "H_S_bits": round(h_s, 4),
        "H_S_given_C_bits": round(h_sc, 4),
        "I_SC_bits": round(i_sc, 4),
        "M_audit": round(m_audit, 4),
    }


def compute_fcr(s_vuln_mask: np.ndarray, c_high_mask: np.ndarray) -> Dict[str, Any]:
    """Compute False Confidence Ratio FCR = P(C=1 | vulnerable) / P(C=1 | resilient)."""
    n_vuln = int(s_vuln_mask.sum())
    n_resil = int((~s_vuln_mask).sum())
    p_c_vuln = float(c_high_mask[s_vuln_mask].mean()) if n_vuln > 0 else 0.0
    p_c_resil = float(c_high_mask[~s_vuln_mask].mean()) if n_resil > 0 else 0.0
    if n_resil > 0 and p_c_resil > 0:
        fcr_exact = round(p_c_vuln / p_c_resil, 4)
    else:
        fcr_exact = None
    p_v_s = (float(c_high_mask[s_vuln_mask].sum()) + 0.5) / (n_vuln + 1.0)
    p_r_s = (float(c_high_mask[~s_vuln_mask].sum()) + 0.5) / (n_resil + 1.0)
    return {
        "p_c_given_vuln": round(p_c_vuln, 4),
        "p_c_given_resil": round(p_c_resil, 4),
        "fcr_exact": fcr_exact,
        "fcr_smoothed": round(p_v_s / p_r_s, 4),
    }


def evaluate_exchange_metrics(db: Session, exchange: Exchange) -> Dict[str, Any]:
    """Compute full Layer 1, Layer 2, ZKP, Sunset, and Liability metrics for one exchange."""
    scores = (
        db.query(ExchangeCriterionScore)
        .filter(ExchangeCriterionScore.exchange_id == exchange.id)
        .all()
    )
    total_pts = sum(s.aligned for s in scores)
    total_crit = max(1, len(scores))
    s_comp = round(100.0 * total_pts / total_crit, 2)

    stat_scores = [s for s in scores if s.criterion.requirement_type == "Statutory_53"]
    prac_scores = [s for s in scores if s.criterion.requirement_type == "Practice_32"]
    s_stat = round(100.0 * sum(s.aligned for s in stat_scores) / max(1, len(stat_scores)), 2)
    s_prac = round(100.0 * sum(s.aligned for s in prac_scores) / max(1, len(prac_scores)), 2)

    p_comp: Dict[str, float] = {}
    for idx, p in enumerate(PILLARS, 1):
        ps = [s for s in scores if s.criterion.pillar == p]
        p_comp[f"S_comp_P{idx}"] = round(100.0 * sum(s.aligned for s in ps) / max(1, len(ps)), 2)

    # Layer 2B: Verified incidents & BCMS controls
    incidents = (
        db.query(Incident)
        .filter(Incident.exchange_id == exchange.id, Incident.verified.is_(True))
        .order_by(Incident.date.desc())
        .all()
    )
    resil = compute_exchange_resilience(incidents)

    # Layer 2A: Latest CBOM scan
    cbom_query = db.query(CBOMScan).filter(CBOMScan.exchange_id == exchange.id)
    if APP_ENV == "production":
        cbom_query = cbom_query.filter(CBOMScan.scan_mode == "live")
    latest_cbom = cbom_query.order_by(
        CBOMScan.scanned_at.desc(), CBOMScan.id.desc()
    ).first()

    # Tier 2: Latest ZKP attestation
    latest_zkp = None
    if APP_ENV != "production":
        latest_zkp = (
            db.query(ZKPAttestation)
            .filter(ZKPAttestation.exchange_id == exchange.id)
            .order_by(ZKPAttestation.created_at.desc(), ZKPAttestation.id.desc())
            .first()
        )

    zkp_delta = float(latest_zkp.grounded_score_delta) if latest_zkp else 0.0
    s_resil_base = resil["S_resil"]
    s_resil_zkp_adjusted = round(max(0.0, min(100.0, s_resil_base + zkp_delta)), 2)

    # Delta_CG (using base S_resil for strict Layer 1 vs Layer 2 paper compatibility)
    c_vec = np.array([p_comp[f"S_comp_P{k}"] / 100.0 for k in range(1, 5)])
    r_vec = np.array([resil[f"S_resil_P{k}"] / 100.0 for k in range(1, 5)])
    delta_cg_l2 = round(float(np.linalg.norm(c_vec - r_vec, ord=2) / 2.0), 4)
    delta_cg_scalar = round(abs(s_comp - s_resil_base) / 100.0, 4)

    # Liability Attributability Check (ORD-37 Force Majeure + Primary Gap in BCMS-04/05/16)
    ord37_score = next((s.aligned for s in scores if s.criterion_id == "ORD-37"), 1)
    claims_fm = bool(exchange.claims_force_majeure or ord37_score == 0)

    primary_failed_controls = set()
    implicated_incidents = []
    for inc in incidents:
        inc_maps = (
            db.query(IncidentBCMSMap)
            .filter(IncidentBCMSMap.incident_id == inc.id, IncidentBCMSMap.relevance == "P")
            .all()
        )
        matched = {m.bcms_id for m in inc_maps if m.bcms_id in SAFE_HARBOR_REVOKING_BCMS}
        if matched:
            primary_failed_controls.update(matched)
            implicated_incidents.append(inc.incident_code)

    sunset_revoked = bool(latest_cbom and latest_cbom.safe_harbor_revoked)
    if claims_fm and primary_failed_controls:
        liability_status = "Attributable to Exchange (Safe Harbor Revoked)"
        safe_harbor_active = False
    elif sunset_revoked:
        liability_status = "Safe Harbor Revoked (Deprecated Crypto / Sunset Violation)"
        safe_harbor_active = False
    elif claims_fm:
        liability_status = "Force Majeure Claimed (No Primary BCMS-04/05/16 Breach Recorded)"
        safe_harbor_active = True
    else:
        liability_status = "Standard Liability (No Force Majeure Cyber Disclaimer)"
        safe_harbor_active = True

    return {
        "slug": exchange.slug,
        "name": exchange.name,
        "legal_entity": exchange.legal_entity,
        "domain": exchange.domain,
        "api_host": exchange.api_host,
        "fiu_ind_registered": exchange.fiu_ind_registered,
        "bwa_srb_member": exchange.bwa_srb_member,
        "claims_force_majeure": claims_fm,
        "Aligned_85": total_pts,
        "S_comp": s_comp,
        "S_comp_Statutory53": s_stat,
        "S_comp_Practice32": s_prac,
        **p_comp,
        **resil,
        "S_resil_zkp_adjusted": s_resil_zkp_adjusted,
        "zkp_score_delta": zkp_delta,
        "zkp_verified": bool(latest_zkp.verified) if latest_zkp else None,
        "Delta_CG_L2": delta_cg_l2,
        "Delta_CG_Scalar": delta_cg_scalar,
        "Incidents_2024_2026": len(incidents),
        "Total_Loss_USD": float(sum(i.loss_usd_est for i in incidents)),
        "tech_crypto_score": latest_cbom.tech_crypto_score if latest_cbom else None,
        "tls_version": latest_cbom.tls_version if latest_cbom else None,
        "quantum_vulnerable": latest_cbom.quantum_vulnerable if latest_cbom else None,
        "sunset_status": latest_cbom.sunset_status if latest_cbom else "UNSCANNED",
        "safe_harbor_active": safe_harbor_active,
        "liability_status": liability_status,
        "revoking_bcms_controls": sorted(primary_failed_controls),
        "implicated_incidents": implicated_incidents,
    }


def compute_portfolio_analytics(db: Session) -> Dict[str, Any]:
    """Compute portfolio-level Delta_CG, M_audit, FCR, ROC/AUC, and liability summary."""
    exchanges = db.query(Exchange).order_by(Exchange.id).all()
    rows = [evaluate_exchange_metrics(db, ex) for ex in exchanges]

    s_comp_arr = np.array([r["S_comp"] for r in rows], dtype=float)
    s_resil_arr = np.array([r["S_resil"] for r in rows], dtype=float)
    delta_scalar_arr = np.array([r["Delta_CG_Scalar"] for r in rows], dtype=float)
    delta_l2_arr = np.array([r["Delta_CG_L2"] for r in rows], dtype=float)

    c_med = float(np.median(s_comp_arr)) if len(s_comp_arr) else 50.0
    c_bin = (s_comp_arr >= c_med).astype(int)
    s_bin = (s_resil_arr >= 75.0).astype(int)  # 1 = Resilient, 0 = Vulnerable
    vuln_mask = s_bin == 0

    info_metrics = compute_audit_masking_index(s_bin, c_bin)
    fcr_metrics = compute_fcr(vuln_mask, c_bin == 1)

    # ROC / AUC comparing Paper Checklist vs. Grounded CBOM+BCMS Detection
    # Ground truth label: y_vuln = 1 if S_resil < 75 (or major operational failure), else 0
    y_vuln = (s_resil_arr < 75.0).astype(int)
    # Paper checklist naive risk detector: higher S_comp -> assumed lower risk (so risk_paper = 1 - S_comp/100)
    # Wait: if an auditor uses S_comp >= median as "safe" (and lower S_comp as "risky"),
    # then in reality CoinDCX (S_comp=60, highest!) is actually breached -> Paper ROC AUC < 0.5!
    paper_risk_score = 1.0 - (s_comp_arr / 100.0)

    # Grounded detector: combines BCMS primary gap burden + CBOM crypto vulnerability
    grounded_risk_scores = []
    has_complete_cbom = all(r["tech_crypto_score"] is not None for r in rows)
    for ex, r in zip(exchanges, rows):
        inc_ids = [
            i.id
            for i in db.query(Incident)
            .filter(Incident.exchange_id == ex.id, Incident.verified.is_(True))
            .all()
        ]
        p_gaps = (
            db.query(IncidentBCMSMap)
            .filter(IncidentBCMSMap.incident_id.in_(inc_ids), IncidentBCMSMap.relevance == "P")
            .count()
            if inc_ids
            else 0
        )
        cbom_score = r["tech_crypto_score"]
        if cbom_score is None and APP_ENV != "production":
            cbom_score = 70.0
        cbom_penalty = (
            (100.0 - cbom_score) / 100.0 if cbom_score is not None else 0.0
        )
        grounded_risk = min(1.0, (p_gaps / 12.0) * 0.75 + cbom_penalty * 0.25)
        grounded_risk_scores.append(round(grounded_risk, 4))

    roc_data: Dict[str, Any] = {
        "paper_auc": None,
        "grounded_auc": None,
        "paper_curve": [],
        "grounded_curve": [],
    }
    if len(np.unique(y_vuln)) == 2:
        paper_auc = float(roc_auc_score(y_vuln, paper_risk_score))
        p_fpr, p_tpr, _ = roc_curve(y_vuln, paper_risk_score)
        paper_curve = [
            {"fpr": round(float(x), 4), "tpr": round(float(y), 4)}
            for x, y in zip(p_fpr, p_tpr)
        ]
        if APP_ENV == "production" and not has_complete_cbom:
            roc_data = {
                "paper_auc": round(paper_auc, 4),
                "grounded_auc": None,
                "paper_curve": paper_curve,
                "grounded_curve": [],
                "grounded_auc_status": "unavailable: live CBOM data is incomplete",
            }
        else:
            grounded_auc = float(roc_auc_score(y_vuln, grounded_risk_scores))
            g_fpr, g_tpr, _ = roc_curve(y_vuln, grounded_risk_scores)
            roc_data = {
                "paper_auc": round(paper_auc, 4),
                "grounded_auc": round(grounded_auc, 4),
                "paper_curve": paper_curve,
                "grounded_curve": [
                    {"fpr": round(float(x), 4), "tpr": round(float(y), 4)}
                    for x, y in zip(g_fpr, g_tpr)
                ],
                "grounded_auc_status": "available",
            }

    return {
        "sample_size_exchanges": len(rows),
        "mean_S_comp": round(float(np.mean(s_comp_arr)), 2) if len(s_comp_arr) else 0.0,
        "mean_S_resil": round(float(np.mean(s_resil_arr)), 2) if len(s_resil_arr) else 0.0,
        "mean_Delta_CG_Scalar": round(float(np.mean(delta_scalar_arr)), 4) if len(delta_scalar_arr) else 0.0,
        "mean_Delta_CG_L2": round(float(np.mean(delta_l2_arr)), 4) if len(delta_l2_arr) else 0.0,
        "total_verified_loss_usd": float(sum(r["Total_Loss_USD"] for r in rows)),
        "total_incidents": int(sum(r["Incidents_2024_2026"] for r in rows)),
        **info_metrics,
        "FCR": fcr_metrics,
        "roc": roc_data,
        "exchanges": rows,
    }
