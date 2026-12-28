"""
Quantitative Compliance-Grounding Audit Pipeline
Implements:
  - Ordekian et al. (2025) 85-criterion MiCA/DORA Layer 1 scoring (S_comp)
  - Yavas & Bromme (2026) 25-control BCMS Layer 2 incident mapping
  - Adhikari et al. Compliance-Grounding metrics:
      * Compliance-Grounding Gap (Delta_CG)
      * Audit Masking Index (M_audit)
      * False Confidence Ratio (FCR)
  - Pearson r, Spearman rho, and 10,000-iteration bootstrap 95% CIs
  - Sensitivity checks & publication-grade figures (300 DPI PNG & PDF)
"""

import json
import logging
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
DELIV_DIR = ROOT / "deliverables"
FIG_DIR = ROOT / "figures"
logger = logging.getLogger(__name__)

EXCHANGES = [
    "CoinDCX",
    "WazirX",
    "ZebPay",
    "Unocoin",
    "CoinSwitch",
    "Mudrex",
    "Delta Exchange India",
]

PILLARS = [
    "Institutional Legitimacy",
    "Operational Risk Management",
    "Exchange Liability",
    "Incident Management & Disclosure",
]

PILLAR_SHORT = {
    "Institutional Legitimacy": "P1: Legitimacy",
    "Operational Risk Management": "P2: Op. Risk",
    "Exchange Liability": "P3: Liability",
    "Incident Management & Disclosure": "P4: Disclosure",
}


def binary_entropy(p: np.ndarray) -> float:
    """Compute Shannon entropy H(X) in bits for a discrete empirical array."""
    if len(p) == 0:
        return 0.0
    _, counts = np.unique(p, return_counts=True)
    probs = counts / counts.sum()
    return float(-np.sum(probs * np.log2(probs)))


def conditional_entropy_and_mi(
    s_vec: np.ndarray, c_vec: np.ndarray
) -> tuple[float, float, float, float]:
    """
    Compute H(S), H(S|C), I(S;C), and Audit Masking Index M_audit = H(S|C) / H(S).
    Returns (H_S, H_S_given_C, I_SC, M_audit).
    """
    h_s = binary_entropy(s_vec)
    if h_s == 0.0:
        return 0.0, 0.0, 0.0, 1.0
    n = len(s_vec)
    h_s_given_c = 0.0
    for c_val in np.unique(c_vec):
        mask = c_vec == c_val
        p_c = mask.sum() / n
        h_s_given_c += p_c * binary_entropy(s_vec[mask])
    i_sc = max(0.0, h_s - h_s_given_c)
    m_audit = h_s_given_c / h_s
    return float(h_s), float(h_s_given_c), float(i_sc), float(m_audit)


def compute_fcr(
    s_vuln_mask: np.ndarray, c_high_mask: np.ndarray
) -> dict[str, float | None]:
    """
    False Confidence Ratio:
      FCR = P(C=1 | s in S_vuln) / P(C=1 | s in S_resil)
    Uses Laplace smoothing (+0.5 / +1) fallback only if denominator is 0, while
    also returning exact unsmoothed probabilities.
    """
    n_vuln = s_vuln_mask.sum()
    n_resil = (~s_vuln_mask).sum()
    p_c_given_vuln = float(c_high_mask[s_vuln_mask].mean()) if n_vuln > 0 else np.nan
    p_c_given_resil = float(c_high_mask[~s_vuln_mask].mean()) if n_resil > 0 else np.nan
    if n_resil > 0 and p_c_given_resil > 0:
        fcr_exact = p_c_given_vuln / p_c_given_resil
    else:
        fcr_exact = np.inf if p_c_given_vuln > 0 else np.nan
    # Haldane-Anscombe smoothed FCR for bootstrap stability
    p_v_s = (c_high_mask[s_vuln_mask].sum() + 0.5) / (n_vuln + 1.0)
    p_r_s = (c_high_mask[~s_vuln_mask].sum() + 0.5) / (n_resil + 1.0)
    fcr_smoothed = float(p_v_s / p_r_s)
    return {
        "p_c_given_vuln": p_c_given_vuln,
        "p_c_given_resil": p_c_given_resil,
        "fcr_exact": float(fcr_exact) if np.isfinite(fcr_exact) else None,
        "fcr_smoothed": fcr_smoothed,
    }


def main(seed: int = 42, write_results: bool = True) -> dict[str, Any]:
    """Recompute primary scores, tables, figures, and bootstrap intervals."""
    DELIV_DIR.mkdir(parents=True, exist_ok=True)
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    df_crit = pd.read_csv(DATA_DIR / "ordekian_85_criteria.csv")
    df_l1 = pd.read_csv(DATA_DIR / "layer1_exchange_scores.csv")
    df_l2 = pd.read_csv(DATA_DIR / "layer2_incidents_2024_2026.csv")
    df_bcms = pd.read_csv(DATA_DIR / "bcms_25_controls_mapping.csv")
    manifest_path = DATA_DIR / "layer1_source_manifest.csv"
    df_manifest = (
        pd.read_csv(manifest_path, encoding="utf-8-sig")
        if manifest_path.exists()
        else pd.DataFrame(columns=["exchange", "archived_path", "status"])
    )

    archive_status_by_ex: dict[str, str] = {}
    for ex in EXCHANGES:
        col = f"{ex}_archive_status"
        if col in df_l1.columns:
            vals = df_l1[col].dropna().astype(str).unique().tolist()
            if vals:
                archive_status_by_ex[ex] = vals[0]
                continue
        ex_rows_m = df_manifest.loc[df_manifest["exchange"] == ex]
        statuses = [str(s).strip() for s in ex_rows_m.get("status", pd.Series(dtype=str)).dropna()]
        if any("unverifiable" in s.lower() or "cloudflare" in s.lower() for s in statuses):
            archive_status_by_ex[ex] = "unverifiable – Cloudflare blocked"
        else:
            archive_status_by_ex[ex] = "verified_local_archive"

    # ------------------------------------------------------------------
    # 1. Layer 1 Scores (S_comp)
    # ------------------------------------------------------------------
    ex_rows = []
    for ex in EXCHANGES:
        total_pts = int(df_l1[ex].sum())
        s_comp = 100.0 * total_pts / 85.0
        stat_mask = df_l1["requirement_type"] == "Statutory_53"
        prac_mask = df_l1["requirement_type"] == "Practice_32"
        s_stat = 100.0 * df_l1.loc[stat_mask, ex].sum() / 53.0
        s_prac = 100.0 * df_l1.loc[prac_mask, ex].sum() / 32.0

        p_comp = {}
        for idx, p in enumerate(PILLARS, 1):
            pm = df_l1["pillar"] == p
            p_comp[f"S_comp_P{idx}"] = 100.0 * df_l1.loc[pm, ex].mean()

        # Layer 2 grounded deductions
        inc_ex = df_l2[df_l2["exchange"] == ex]
        r_p1 = max(0.0, 100.0 - float(inc_ex["p1_ded"].sum()))
        r_p2 = max(0.0, 100.0 - float(inc_ex["p2_ded"].sum()))
        r_p3 = max(0.0, 100.0 - float(inc_ex["p3_ded"].sum()))
        r_p4 = max(0.0, 100.0 - float(inc_ex["p4_ded"].sum()))
        s_resil = float(np.mean([r_p1, r_p2, r_p3, r_p4]))

        # Normalized [0,1] vectors
        c_vec = np.array([p_comp[f"S_comp_P{k}"] / 100.0 for k in range(1, 5)])
        r_vec = np.array([r_p1, r_p2, r_p3, r_p4]) / 100.0

        # Adhikari et al. Delta_CG:
        # 4-pillar normalized L2 distance in [0,1] and scalar |S_comp - S_resil|/100
        delta_cg_l2 = float(np.linalg.norm(c_vec - r_vec, ord=2) / np.sqrt(4.0))
        delta_cg_scalar = float(abs(s_comp - s_resil) / 100.0)
        signed_illusion = float((s_comp - s_resil) / 100.0)

        ex_rows.append({
            "Exchange": ex,
            "Aligned_85": total_pts,
            "S_comp": round(s_comp, 2),
            "S_comp_Statutory53": round(s_stat, 2),
            "S_comp_Practice32": round(s_prac, 2),
            "S_comp_P1": round(p_comp["S_comp_P1"], 2),
            "S_comp_P2": round(p_comp["S_comp_P2"], 2),
            "S_comp_P3": round(p_comp["S_comp_P3"], 2),
            "S_comp_P4": round(p_comp["S_comp_P4"], 2),
            "Incidents_2024_2026": int(len(inc_ex)),
            "Total_Loss_USD": float(inc_ex["loss_usd_est"].sum()),
            "S_resil_P1": round(r_p1, 2),
            "S_resil_P2": round(r_p2, 2),
            "S_resil_P3": round(r_p3, 2),
            "S_resil_P4": round(r_p4, 2),
            "S_resil": round(s_resil, 2),
            "Delta_CG_L2": round(delta_cg_l2, 4),
            "Delta_CG_Scalar": round(delta_cg_scalar, 4),
            "Signed_Gap": round(signed_illusion, 4),
            "Archive_Status": archive_status_by_ex.get(ex, "verified_local_archive"),
        })

    df_summary = pd.DataFrame(ex_rows)
    df_summary.to_csv(DELIV_DIR / "exchange_summary.csv", index=False)

    # ------------------------------------------------------------------
    # 2. Pillar-Level Summary
    # ------------------------------------------------------------------
    pillar_rows = []
    for idx, p in enumerate(PILLARS, 1):
        c_vals = df_summary[f"S_comp_P{idx}"].values
        r_vals = df_summary[f"S_resil_P{idx}"].values
        pillar_rows.append({
            "Pillar": p,
            "Criteria_Count": int((df_crit["pillar"] == p).sum()),
            "Mean_S_comp": round(float(np.mean(c_vals)), 2),
            "SD_S_comp": round(float(np.std(c_vals, ddof=1)), 2),
            "Mean_S_resil": round(float(np.mean(r_vals)), 2),
            "SD_S_resil": round(float(np.std(r_vals, ddof=1)), 2),
            "Mean_Abs_Gap": round(float(np.mean(np.abs(c_vals - r_vals))), 2),
        })
    df_pillars = pd.DataFrame(pillar_rows)
    df_pillars.to_csv(DELIV_DIR / "pillar_summary.csv", index=False)

    # ------------------------------------------------------------------
    # 3. Information-Theoretic & Classification Metrics (Adhikari et al.)
    # Baseline classification:
    #   C = 1 if S_comp >= median(S_comp) (high stated compliance signal)
    #   S = 1 if S_resil >= 75 (grounded resilient; <75 = vulnerable/breached/enforced)
    # Also test sensitivity across alternative thresholds!
    # ------------------------------------------------------------------
    s_comp_arr = df_summary["S_comp"].values
    s_resil_arr = df_summary["S_resil"].values
    c_thresh_med = float(np.median(s_comp_arr))
    c_bin = (s_comp_arr >= c_thresh_med).astype(int)
    s_bin = (s_resil_arr >= 75.0).astype(int)  # 1=Resilient, 0=Vulnerable
    vuln_mask = s_bin == 0

    h_s, h_sc, i_sc, m_audit = conditional_entropy_and_mi(s_bin, c_bin)
    fcr_res = compute_fcr(vuln_mask, c_bin == 1)

    # Alternative specification 2: S = 1 only if zero major incidents (S_resil == 100)
    s_bin_strict = (s_resil_arr == 100.0).astype(int)
    _, _, _, m_audit_strict = conditional_entropy_and_mi(s_bin_strict, c_bin)
    fcr_strict = compute_fcr(s_bin_strict == 0, c_bin == 1)

    # Alternative specification 3: C = 1 if S_comp >= 55% (above-half benchmark)
    c_bin_55 = (s_comp_arr >= 55.0).astype(int)
    _, _, _, m_audit_55 = conditional_entropy_and_mi(s_bin, c_bin_55)
    fcr_55 = compute_fcr(vuln_mask, c_bin_55 == 1)

    # Alternative specification 4: Tercile/3-state resilience discretization
    s_terc = np.where(s_resil_arr >= 80, 2, np.where(s_resil_arr >= 60, 1, 0))
    c_terc = np.where(s_comp_arr >= np.percentile(s_comp_arr, 66.7), 2,
                      np.where(s_comp_arr >= np.percentile(s_comp_arr, 33.3), 1, 0))
    _, _, _, m_audit_3state = conditional_entropy_and_mi(s_terc, c_terc)

    # Correlations
    pearson_r, pearson_p = stats.pearsonr(s_comp_arr, s_resil_arr)
    spearman_rho, spearman_p = stats.spearmanr(s_comp_arr, s_resil_arr)

    # ------------------------------------------------------------------
    # 4. 10,000-Iteration Bootstrap Confidence Intervals
    # ------------------------------------------------------------------
    rng = np.random.default_rng(seed)
    n_boot = 10000
    n_ex = len(EXCHANGES)
    boot_delta_l2 = []
    boot_delta_scalar = []
    boot_m_audit = []
    boot_fcr_s = []
    boot_r = []

    delta_l2_arr = df_summary["Delta_CG_L2"].values
    delta_sc_arr = df_summary["Delta_CG_Scalar"].values

    for _ in range(n_boot):
        idx = rng.integers(0, n_ex, size=n_ex)
        boot_delta_l2.append(float(np.mean(delta_l2_arr[idx])))
        boot_delta_scalar.append(float(np.mean(delta_sc_arr[idx])))

        sb = s_bin[idx]
        cb = (s_comp_arr[idx] >= c_thresh_med).astype(int)
        if len(np.unique(sb)) > 1:
            _, _, _, mb = conditional_entropy_and_mi(sb, cb)
            boot_m_audit.append(mb)
            fb = compute_fcr(sb == 0, cb == 1)
            boot_fcr_s.append(fb["fcr_smoothed"])
        if np.std(s_comp_arr[idx]) > 0 and np.std(s_resil_arr[idx]) > 0:
            rb, _ = stats.pearsonr(s_comp_arr[idx], s_resil_arr[idx])
            boot_r.append(float(rb))

    def ci95(arr):
        return [round(float(np.percentile(arr, 2.5)), 4), round(float(np.percentile(arr, 97.5)), 4)]

    # ------------------------------------------------------------------
    # 5. BCMS Summary
    # ------------------------------------------------------------------
    df_bcms_sorted = df_bcms.sort_values(
        by=["primary_count", "total_implicated"], ascending=[False, False]
    )
    df_bcms_sorted.to_csv(DELIV_DIR / "bcms_summary.csv", index=False)

    results = {
        "sample_size_exchanges": n_ex,
        "criteria_total": 85,
        "criteria_statutory": 53,
        "criteria_practice": 32,
        "incidents_verified": len(df_l2),
        "total_verified_loss_usd": float(df_l2["loss_usd_est"].sum()),
        "mean_S_comp": round(float(np.mean(s_comp_arr)), 2),
        "sd_S_comp": round(float(np.std(s_comp_arr, ddof=1)), 2),
        "mean_S_resil": round(float(np.mean(s_resil_arr)), 2),
        "sd_S_resil": round(float(np.std(s_resil_arr, ddof=1)), 2),
        "mean_Delta_CG_L2": round(float(np.mean(delta_l2_arr)), 4),
        "ci95_Delta_CG_L2": ci95(boot_delta_l2),
        "mean_Delta_CG_Scalar": round(float(np.mean(delta_sc_arr)), 4),
        "ci95_Delta_CG_Scalar": ci95(boot_delta_scalar),
        "H_S_bits": round(h_s, 4),
        "H_S_given_C_bits": round(h_sc, 4),
        "I_SC_bits": round(i_sc, 4),
        "M_audit": round(m_audit, 4),
        "ci95_M_audit": ci95(boot_m_audit),
        "FCR": fcr_res,
        "ci95_FCR_smoothed": ci95(boot_fcr_s),
        "pearson_r": round(float(pearson_r), 4),
        "pearson_p": round(float(pearson_p), 4),
        "ci95_pearson_r": ci95(boot_r),
        "spearman_rho": round(float(spearman_rho), 4),
        "spearman_p": round(float(spearman_p), 4),
        "sensitivity": {
            "strict_zero_incident_resilience": {
                "M_audit": round(m_audit_strict, 4),
                "FCR": fcr_strict,
            },
            "threshold_55_compliance": {
                "M_audit": round(m_audit_55, 4),
                "FCR": fcr_55,
            },
            "three_state_discretization": {
                "M_audit": round(m_audit_3state, 4),
            },
        },
        "top_bcms_controls": df_bcms_sorted[["bcms_id", "description", "primary_count", "secondary_count", "total_implicated"]].head(10).to_dict(orient="records"),
    }

    if write_results:
        (DELIV_DIR / "audit_results.json").write_text(
            json.dumps(results, indent=2), encoding="utf-8"
        )

    logger.info("Primary exchange summary:\n%s", df_summary[
        ["Exchange", "S_comp", "S_resil", "Delta_CG_L2", "Delta_CG_Scalar", "Incidents_2024_2026"]
    ].to_string(index=False))
    logger.info("Primary metrics: %s", json.dumps({k: results[k] for k in [
        "mean_S_comp", "mean_S_resil", "mean_Delta_CG_L2", "ci95_Delta_CG_L2",
        "M_audit", "ci95_M_audit", "FCR", "pearson_r", "pearson_p", "spearman_rho"
    ]}, indent=2))

    # ------------------------------------------------------------------
    # 6. Generate Publication Figures
    # ------------------------------------------------------------------
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 11,
        "axes.labelsize": 10,
    })

    # Figure 1: Dumbbell + Scatter of S_comp vs S_resil
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.8))
    df_plot = df_summary.sort_values("Delta_CG_L2", ascending=True)
    y_pos = np.arange(len(df_plot))

    for idx, (_, row) in enumerate(df_plot.iterrows()):
        ax1.plot([row["S_resil"], row["S_comp"]], [idx, idx], color="#7F8C8D", lw=2, zorder=1)
        ax1.text((row["S_resil"] + row["S_comp"]) / 2, idx + 0.18,
                 f"Δ={row['Delta_CG_L2']:.2f}", ha="center", va="bottom", fontsize=8, color="#34495E")
    ax1.scatter(df_plot["S_comp"], y_pos, color="#1F4E79", s=85, label="Stated Compliance ($S_{comp}$)", zorder=3)
    ax1.scatter(df_plot["S_resil"], y_pos, color="#C0392B", marker="D", s=75, label="Grounded Resilience ($S_{resil}$)", zorder=3)
    ax1.set_yticks(y_pos)
    ax1.set_yticklabels(df_plot["Exchange"])
    ax1.set_xlim(0, 108)
    ax1.set_xlabel("Score (0–100 Scale)")
    ax1.set_title("(a) Paper Compliance vs. Grounded Resilience")
    ax1.grid(axis="x", linestyle="--", alpha=0.4)
    ax1.legend(loc="lower right", fontsize=8.5, frameon=True)

    # Panel (b): Scatter with Compliance-Grounding Illusion Quadrant
    ax2.scatter(df_summary["S_comp"], df_summary["S_resil"], color="#2E86C1", s=95, edgecolor="black", zorder=3)
    ax2.plot([0, 100], [0, 100], "k--", alpha=0.5, label="Perfect Grounding ($S_{comp} = S_{resil}$)")
    ax2.axhline(75, color="#C0392B", linestyle=":", alpha=0.6, label="Resilience Threshold (75)")
    ax2.axvline(c_thresh_med, color="#1F4E79", linestyle=":", alpha=0.6, label=f"Median Compliance ({c_thresh_med:.1f})")
    offsets = {
        "CoinDCX": (1.5, -5.0),
        "WazirX": (1.8, 2.5),
        "ZebPay": (1.5, 2.5),
        "Unocoin": (-6.5, -5.5),
        "CoinSwitch": (1.6, 1.5),
        "Mudrex": (2.0, -4.0),
        "Delta Exchange India": (-12.5, -7.5),
    }
    for _, row in df_summary.iterrows():
        dx, dy = offsets.get(row["Exchange"], (1.0, 2.0))
        ax2.annotate(
            row["Exchange"],
            (row["S_comp"], row["S_resil"]),
            xytext=(row["S_comp"] + dx, row["S_resil"] + dy),
            fontsize=8.3,
            arrowprops=dict(arrowstyle="-", color="#7F8C8D", lw=0.8),
        )
    ax2.set_xlim(35, 80)
    ax2.set_ylim(25, 108)
    ax2.set_xlabel("Stated Paper Compliance $S_{comp}$ (0–100)")
    ax2.set_ylabel("Grounded Operational Resilience $S_{resil}$ (0–100)")
    ax2.set_title(f"(b) Compliance-Grounding Scatter ($r = {pearson_r:.2f}, p = {pearson_p:.2f}$)")
    ax2.grid(True, linestyle="--", alpha=0.4)
    ax2.legend(loc="lower left", fontsize=8, frameon=True)

    plt.tight_layout()
    fig.savefig(FIG_DIR / "fig1_compliance_vs_resilience.png", dpi=300)
    fig.savefig(FIG_DIR / "fig1_compliance_vs_resilience.pdf")
    plt.close(fig)

    # Figure 2: 4-Pillar Stated vs Grounded Heatmap
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 4.6), sharey=True)
    comp_mat = df_summary[["S_comp_P1", "S_comp_P2", "S_comp_P3", "S_comp_P4"]].values
    resil_mat = df_summary[["S_resil_P1", "S_resil_P2", "S_resil_P3", "S_resil_P4"]].values
    col_labels = [PILLAR_SHORT[p] for p in PILLARS]

    im1 = ax1.imshow(comp_mat, cmap="YlGnBu", vmin=0, vmax=100, aspect="auto")
    ax1.set_xticks(range(4))
    ax1.set_xticklabels(col_labels, rotation=15, ha="right")
    ax1.set_yticks(range(n_ex))
    ax1.set_yticklabels(df_summary["Exchange"])
    ax1.set_title("(a) Layer 1: Stated MiCA/DORA Alignment (%)")
    for i in range(n_ex):
        for j in range(4):
            val = comp_mat[i, j]
            ax1.text(j, i, f"{val:.1f}", ha="center", va="center",
                     color="white" if val > 58 else "black", fontsize=8.5, fontweight="bold")

    im2 = ax2.imshow(resil_mat, cmap="RdYlGn", vmin=0, vmax=100, aspect="auto")
    ax2.set_xticks(range(4))
    ax2.set_xticklabels(col_labels, rotation=15, ha="right")
    ax2.set_title("(b) Layer 2: Incident-Grounded Resilience (%)")
    for i in range(n_ex):
        for j in range(4):
            val = resil_mat[i, j]
            ax2.text(j, i, f"{val:.0f}", ha="center", va="center",
                     color="white" if val < 35 else "black", fontsize=8.5, fontweight="bold")

    cbar = fig.colorbar(im2, ax=[ax1, ax2], fraction=0.025, pad=0.03)
    cbar.set_label("Score (0–100)")
    plt.savefig(FIG_DIR / "fig2_four_pillar_heatmap.png", dpi=300, bbox_inches="tight")
    plt.savefig(FIG_DIR / "fig2_four_pillar_heatmap.pdf", bbox_inches="tight")
    plt.close(fig)

    # Figure 3: BCMS-25 Incident Matrix & Top Implicated Controls
    inc_cols = [r["incident_id"] for _, r in df_l2.iterrows()]
    val_map = {"P": 2, "S": 1, "-": 0}
    mat = np.zeros((len(df_bcms), len(inc_cols)))
    for i, row in df_bcms.iterrows():
        for j, ic in enumerate(inc_cols):
            mat[i, j] = val_map.get(row[ic], 0)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 7.2), gridspec_kw={"width_ratios": [1.55, 1.0]})
    from matplotlib.colors import ListedColormap
    cmap_bcms = ListedColormap(["#F2F3F4", "#F7DC6F", "#C0392B"])
    ax1.imshow(mat, cmap=cmap_bcms, aspect="auto", vmin=0, vmax=2)
    ax1.set_xticks(range(len(inc_cols)))
    ax1.set_xticklabels([f"{ic}\n({df_l2.loc[j, 'exchange'][:7]})" for j, ic in enumerate(inc_cols)],
                        rotation=40, ha="right", fontsize=8)
    ax1.set_yticks(range(len(df_bcms)))
    ax1.set_yticklabels([f"{r['bcms_id']}: {r['description']}" for _, r in df_bcms.iterrows()], fontsize=7.8)
    ax1.set_title("(a) Yavas & Brömme BCMS Control Relevance Across Verified Indian Incidents")
    p_patch = mpatches.Patch(color="#C0392B", label="Primary Relevance (P)")
    s_patch = mpatches.Patch(color="#F7DC6F", label="Secondary Relevance (S)")
    n_patch = mpatches.Patch(color="#F2F3F4", label="Not Implicated (-)")
    ax1.legend(handles=[p_patch, s_patch, n_patch], loc="upper center", bbox_to_anchor=(0.5, -0.15), ncol=3, fontsize=8.5)

    # Panel (b): Ranked bar chart of primary & secondary prevalence
    df_b_top = df_bcms_sorted.head(12).iloc[::-1]
    y_b = np.arange(len(df_b_top))
    ax2.barh(y_b, df_b_top["primary_count"], color="#C0392B", label="Primary")
    ax2.barh(y_b, df_b_top["secondary_count"], left=df_b_top["primary_count"], color="#F7DC6F", label="Secondary")
    ax2.set_yticks(y_b)
    ax2.set_yticklabels(df_b_top["bcms_id"], fontsize=8.5)
    ax2.set_xlabel("Number of Verified Incidents Implicated (out of 11)")
    ax2.set_title("(b) Most Underrepresented BCMS Controls")
    ax2.grid(axis="x", linestyle="--", alpha=0.4)
    ax2.legend(loc="lower right", fontsize=8.5)

    plt.tight_layout()
    fig.savefig(FIG_DIR / "fig3_bcms_incident_matrix.png", dpi=300, bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig3_bcms_incident_matrix.pdf", bbox_inches="tight")
    plt.close(fig)

    # Figure 4: Bootstrap Distributions (Delta_CG & M_audit)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.3))
    ax1.hist(boot_delta_l2, bins=30, color="#2E86C1", alpha=0.78, edgecolor="white")
    ax1.axvline(results["mean_Delta_CG_L2"], color="#C0392B", lw=2, label=f"Mean = {results['mean_Delta_CG_L2']:.3f}")
    ax1.axvline(results["ci95_Delta_CG_L2"][0], color="black", linestyle="--", lw=1.2,
                label=f"95% CI [{results['ci95_Delta_CG_L2'][0]:.3f}, {results['ci95_Delta_CG_L2'][1]:.3f}]")
    ax1.axvline(results["ci95_Delta_CG_L2"][1], color="black", linestyle="--", lw=1.2)
    ax1.set_xlabel(r"Mean 4-Pillar Compliance-Grounding Gap ($\overline{\Delta}_{CG}$)")
    ax1.set_ylabel("Bootstrap Frequency (10,000 resamples)")
    ax1.set_title(r"(a) Bootstrap Distribution of $\overline{\Delta}_{CG}$")
    ax1.legend(fontsize=8.5)

    ax2.hist(boot_m_audit, bins=25, color="#8E44AD", alpha=0.75, edgecolor="white")
    ax2.axvline(results["M_audit"], color="#C0392B", lw=2, label=f"Observed $M_{{audit}}$ = {results['M_audit']:.3f}")
    ax2.axvline(results["ci95_M_audit"][0], color="black", linestyle="--", lw=1.2,
                label=f"95% CI [{results['ci95_M_audit'][0]:.3f}, {results['ci95_M_audit'][1]:.3f}]")
    ax2.axvline(results["ci95_M_audit"][1], color="black", linestyle="--", lw=1.2)
    ax2.set_xlabel(r"Audit Masking Index ($M_{audit} = H(S \mid C) / H(S)$)")
    ax2.set_ylabel("Bootstrap Frequency")
    ax2.set_title(r"(b) Bootstrap Distribution of $M_{audit}$")
    ax2.legend(fontsize=8.5)

    plt.tight_layout()
    fig.savefig(FIG_DIR / "fig4_bootstrap_masking_sensitivity.png", dpi=300)
    fig.savefig(FIG_DIR / "fig4_bootstrap_masking_sensitivity.pdf")
    plt.close(fig)
    logger.info("Saved four figures to %s", FIG_DIR)
    return results


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    main()
