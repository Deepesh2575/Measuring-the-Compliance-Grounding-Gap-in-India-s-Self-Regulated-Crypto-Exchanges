# Human Second-Coder Instructions (Blinded Inter-Rater Audit)

This guide explains how to complete the blinded second-coder worksheet in `deliverables/inter_rater_template.csv` and compute real pre-adjudication agreement and Cohen's kappa.

## 1. Blinding Rule

- Use **only** `deliverables/inter_rater_template.csv` and the archived local documents listed in its `source_inventory` column (under `data/layer1_docs/`).
- **Do not open** `deliverables/inter_rater_pairing_key.csv` or `data/layer1_exchange_scores.csv` before submitting your completed ratings.

## 2. Coding States (`second_coder_state` column)

Fill `second_coder_state` for every row using **one** of these five exact values:

| State | Meaning | Binary Alignment |
|---|---|---|
| `✓` | **Statutory requirement aligned** (required `Statutory_53` standard met; or for `Adverse` criteria, adverse clause is *absent*) | `1` (Aligned) |
| `(✓)` | **Best-practice aligned** (`Practice_32` criterion met; or for `Adverse` criteria, adverse practice is *absent*) | `1` (Aligned) |
| `(×)` | **Best-practice not aligned** (`Practice_32` criterion missing/contradicted; or for `Adverse` criteria, adverse practice is *present*) | `0` (Not aligned) |
| `×` | **Statutory requirement not aligned** (`Statutory_53` criterion missing/contradicted; or for `Adverse` criteria, adverse clause is *present*) | `0` (Not aligned) |
| `unassessable` | **No verifiable archived source** (e.g., `Unocoin`, which is `unverifiable – Cloudflare blocked`) | Excluded from agreement denominator and reported separately |

> **Note on `polarity`:**
> - **Positive:** code `✓` or `(✓)` when the disclosure/control is present in the exchange's archived documents.
> - **Adverse:** code `×` or `(×)` when the adverse clause (e.g., cyberattack *force majeure*, liability disclaimer, omnibus commingling) is **present**, and `✓` or `(✓)` only when it is **absent** in reviewed policies.

For each row, also fill:
- `evidence_file_page_or_paragraph`: archived filename and section/line/page reference (or `N/A` if `unassessable`).
- `quote_or_reason`: short verbatim excerpt or concise coding rationale.

## 3. Compute Real Agreement and Cohen's Kappa

Once `deliverables/inter_rater_template.csv` is filled and saved, run from the repository root:

```powershell
.\.venv\Scripts\python.exe analysis\inter_rater_workflow.py score `
  --template deliverables\inter_rater_template.csv `
  --key deliverables\inter_rater_pairing_key.csv `
  --report deliverables\inter_rater_report.json
```

This writes pre-adjudication percent agreement, unweighted Cohen's kappa, per-exchange agreement, and assessable/unassessable counts to `deliverables/inter_rater_report.json` with `"human_validation_status": "completed"` and `"simulated_for_testing": false`.
