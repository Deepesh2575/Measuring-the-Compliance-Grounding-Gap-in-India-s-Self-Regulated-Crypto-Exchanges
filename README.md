# Measuring the Compliance–Grounding Gap in India's Self-Regulated Crypto Exchanges

This repository contains an exploratory, non-causal audit of public disclosures and incident-grounded resilience for seven INR-dealing exchanges: CoinDCX, WazirX, ZebPay, Unocoin, CoinSwitch, Mudrex, and Delta Exchange India.

The research combines an 85-criterion disclosure benchmark, an 11-incident register with four-pillar expert deductions, and 25 blockchain-specific security-control mappings. Its scores describe the coded public record and selected historical incidents; they are not a legal opinion, security certification, or forecast of future exchange performance.

## Research layers

1. **Disclosure alignment:** 85 criteria across Institutional Legitimacy (9), Operational Risk Management (23), Exchange Liability (11), and Incident Management & Disclosure (42). Raw criterion states are preserved in the score CSV; the published score is `S_comp = 100 × aligned criteria / 85`.
2. **Incident-grounded resilience:** incident-level expert deductions are aggregated by pillar as `S_resil^(P) = max(0, 100 − Σ deductions)` and averaged across four pillars. BCMS-01–25 mappings are expert-coded as primary, secondary, or not implicated.
3. **Gap metrics:** scalar and four-pillar gaps, signed gap, entropy-based audit masking, false confidence ratio, correlations, and threshold classifications. The primary thresholds remain median compliance and resilience ≥75.

The unit of analysis is the exchange. Results are descriptive associations for this sample and do not establish that disclosures cause or predict security outcomes.

## Architecture

```mermaid
flowchart LR
  subgraph Inputs["Versioned research inputs"]
    R["85-criterion rubric"]
    C["7-exchange coding matrix"]
    I["11-incident ledger"]
    B["BCMS-25 mapping"]
    D["Archived public documents"]
  end
  R --> A["python -m audit.run"]
  C --> A
  I --> A
  B --> A
  A --> T["Summary CSVs + audit_results.json"]
  A --> F["Four paper figures"]
  D --> E["Evidence extractor / T&C analyzer"]
  D --> W["Optional public-document fetcher"]
  C --> IR["Blinded second-coder workflow"]
  IR --> K["Agreement + Cohen's kappa report"]
  T --> API["FastAPI + SQLite"]
  D --> API
  API --> TLS["Public TLS endpoint CBOM"]
  API --> BOM["Dependency-file CycloneDX 1.6 BOM"]
  API --> Z["Pedagogical legacy-key / ZKP simulation"]
```

## Repository map

- `data/` — criterion definitions, exchange scores, incident register, BCMS mappings, document source manifest, archived text/PDFs, and an intentionally empty OSV-compatible advisory snapshot.
- `analysis/` — source-document fetcher, evidence extractor, corpus/workbook builder, NLP agreement benchmark, and second-coder workflow.
- `audit/` — single reproducible pipeline entry point and paths/configuration.
- `app/` — FastAPI service, CSV-backed seed data, analytics, policy analyzer, TLS/dependency CBOM scanners, incident tracking, and educational signature/ZKP simulation.
- `deliverables/` — primary audit results, generated summary tables, provenance/evidence audits, and workbook.
- `figures/` — generated publication figures in PNG and PDF.
- `paper/` — manuscript sources (`main.tex`, `paper.md`) and bibliography.
- `tests/` — API, analysis, and engineering-workflow tests.

## Setup

Python 3.11 or newer is required. All normal analysis, tests, API features, and local advisory checks work offline. The document fetcher and optional OSV lookup are the only intentionally networked workflows.

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

`requirements.txt` pins the libraries used by the analysis scripts, FastAPI app, and tests. Optional lint/type-check tools and pre-commit itself are pinned separately in `requirements-dev.txt`.

### Run the API

```powershell
# Development mode: loads the CSV research data and permits explicitly labelled
# offline TLS/ZKP demo baselines for the interactive dashboard.
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000/docs`. The API includes:

| Route | Purpose |
|---|---|
| `GET /health` | Application and database readiness |
| `GET /api/analytics/overview` | CSV-seeded portfolio metrics and per-exchange scores |
| `POST /api/layer1/analyze` | Criterion-based policy analysis with liability/force-majeure quotes and source-text spans |
| `POST /api/layer2/scan-cbom` | Live public TLS endpoint scan; simulated fallback is opt-in and disabled in production |
| `POST /api/layer2/scan-dependencies` | CycloneDX 1.6 BOM for a supplied requirements/pyproject/npm manifest |
| `POST /api/zkp/simulate` | Explicitly pedagogical key/signature and proof simulation; never evidence of actual custody controls |

The dependency scanner checks the local snapshot in `data/osv_advisories.json` by default. That snapshot currently contains no advisory records: `empty_local_snapshot_no_offline_vulnerability_conclusion` means **unknown**, not “no vulnerabilities.” Set `use_osv: true` to opt in to an online OSV query. Exact resolved package versions are needed for meaningful matching; unpinned constraints are reported as unresolved.

### Production mode

Set `APP_ENV=production` before starting the service. Production seeding loads only the exchange, criteria, score, incident, and BCMS rows from the checked-in CSVs. It does not create synthetic CBOM or ZKP baselines, disallows simulated TLS fallback, and refuses to persist pedagogical simulation results. Configure `DATABASE_URL` and `CORS_ALLOWED_ORIGINS` for the deployment environment. The included SQLite database is for local research use, not a production deployment recommendation.

## Reproduce the paper outputs

Run the primary pipeline from the repository root:

```powershell
.\.venv\Scripts\python.exe -m audit.run --seed 42
```

The runner validates input schemas and sample counts, recomputes the reported scores and figures, performs the 10,000-resample bootstrap with seed 42, enumerates all 5,040 exact exchange permutations, runs seven leave-one-out analyses, evaluates the 35-cell threshold grid, and calculates two explicitly named alternative incident-inclusion sensitivities. Before writing `deliverables/audit_results.json`, it compares every shared value with the checked-in reference and fails on absolute drift greater than `0.0051` (default). The original paper scoring logic and primary thresholds are unchanged. Only seed 42 reproduces the checked-in bootstrap reference.

### Tables and figures

The manuscript's two Section IV tables are reproducible from these generated CSVs:

| Paper output | Generated artifact |
|---|---|
| Four-pillar mean/SD comparison | `deliverables/pillar_summary.csv` |
| Exchange scores, incident counts/losses, and gaps | `deliverables/exchange_summary.csv` |
| Top BCMS-control counts used in the results | `deliverables/bcms_summary.csv` and `deliverables/audit_results.json` |

The Section IV/V figures are regenerated in both PDF and 300-DPI PNG form:

1. `figures/fig1_compliance_vs_resilience`
2. `figures/fig2_four_pillar_heatmap`
3. `figures/fig3_bcms_incident_matrix`
4. `figures/fig4_bootstrap_masking_sensitivity`

The generated outputs feed the figures and tables; the manuscript source files are not automatically edited. Review any manual transcription against the generated CSV/JSON before publication.

Other reproducibility commands:

```powershell
# Extract quote/line evidence from the archived documents.
.\.venv\Scripts\python.exe analysis\verify_layer1_evidence.py

# Compare the automated policy analyzer with the existing human score matrix.
.\.venv\Scripts\python.exe analysis\benchmark_nlp_agreement.py

# Rebuild the source CSVs and formula-linked workbook from the script's
# embedded research definitions. This overwrites those generated CSVs.
.\.venv\Scripts\python.exe analysis\build_corpus_and_workbook.py

# Run all tests.
.\.venv\Scripts\python.exe -m pytest -q
```

The corpus/workbook builder rewrites the rubric, score matrix, incident register, BCMS mapping, and source manifest. Do not run it when preserving manual changes to those files unless regeneration is intended.

## Public-document archive and second coding

### Fetch current public documents

`analysis/fetch_current_documents.py` uses existing manifest URLs and same-host policy links discovered from the Unocoin homepage. It saves the exact response bytes (`.html` or `.pdf`), extracted text (`.txt`), and `fetch_manifest.csv` with status, requested/resolved URL, UTC capture time, title, text length, usability decision, and reason:

```powershell
.\.venv\Scripts\python.exe analysis\fetch_current_documents.py
```

This is the sole required online archive operation. It does not modify the frozen research documents, coding matrix, or scores. It never fills gaps with generated text. A `gap` or `not_usable` status means a coder must locate/review a suitable public document manually; it is not evidence of absence. `usable_candidate` is a mechanical reviewability flag (successful status, ≥1,000 extracted characters, multiple document-specific terms, and no homepage-like title), not an assurance that a source is complete or authoritative.

### Double-code a blinded sample

Generate a deterministic, approximately pillar-stratified template for 20 criteria across all seven exchanges:

```powershell
.\.venv\Scripts\python.exe analysis\inter_rater_workflow.py sample --criteria-count 20 --exchange-count 7 --seed 42
```

Share only `deliverables/inter_rater_template.csv` with the second coder. Keep `deliverables/inter_rater_pairing_key.csv` private; it contains the first-coder labels required for comparison. The second coder independently fills `second_coder_state` with one of `✓`, `(✓)`, `(×)`, `×`, or `unassessable`, plus evidence location and quote/reason. Do not show first-coder states before the second coder submits their ratings.

Score the completed file before discussion/adjudication:

```powershell
.\.venv\Scripts\python.exe analysis\inter_rater_workflow.py score `
  --template deliverables\inter_rater_template.csv `
  --key deliverables\inter_rater_pairing_key.csv
```

The report `deliverables/inter_rater_report.json` includes assessable/unassessable counts, exact binary percent agreement, unweighted Cohen's kappa, and an explicit undefined-kappa status when expected agreement is 1.0. It reports pre-adjudication reliability; it does not treat consensus coding as independent agreement. No second-coder ratings are included or inferred in this repository.

## Data provenance

- Layer-1 definitions, scores, archived document text/PDFs, URLs, and capture dates are in `data/` and the source manifest. Some public pages may be stale, blocked, incomplete, or unavailable; presence in the archive does not establish complete criterion coverage.
- The incident ledger contains 11 curated events and expert-assigned pillar deductions. Its `sources_verified` field often names publishers rather than storing stable direct URLs; transaction hashes, addresses, block references, and source capture dates remain missing for many entries. A ledger row is not an independently verified forensic finding.
- The checked-in `deliverables/audit_results.json` is the reproducibility reference for the existing published headline values. The run validates those values before replacing the file with the extended robustness results.
- The fetcher stores new captures separately under `data/layer1_docs/current_fetches/`; re-captured text must be reviewed and coded explicitly before it can affect the frozen score matrix.
- The local OSV snapshot is empty by design until sourced advisory records are added. An empty file does not imply components are secure.

## Limitations

- **Small, selected sample:** seven exchanges and 11 public incidents cannot support broad population estimates; incident visibility and reporting are not uniform.
- **Exploratory/non-causal:** correlations, gap scores, and thresholds are descriptive and do not establish predictive validity, causation, or the absence of future risk.
- **Single-coder baseline:** the current score matrix has no independent second-coder ratings. The inter-rater workflow is prospective; agreement statistics must only be reported after a second coder completes the blinded template.
- **Incomplete evidence archive:** Unocoin's prior capture was blocked by an anti-bot response; the CoinSwitch security URL returned 404; some archived terms/privacy/security text may be incomplete or stale. The fetcher does not repair those gaps.
- **Subjective deductions and mappings:** incident deductions and BCMS associations are expert judgments applied to recorded event descriptions. A zero deduction or missing control mapping is not proof that a control existed or that no failure occurred.
- **Source provenance gaps:** several incident rows lack direct source URLs, capture dates, and transaction-level artifacts. The register records reported values, not independent on-chain verification.
- **Benchmark transferability:** the 85-criterion benchmark was adapted from a European MiCA/DORA context to Indian law and voluntary guidance. Its scores should not be read as a legal-compliance determination.
- **Telemetry scope:** public TLS scans reveal endpoint-level properties only, not exchange-internal key custody, vendor access, or resilience. The dependency BOM describes only the supplied manifest and advisory data available at scan time.
- **Pedagogical cryptography:** the legacy-key and ZKP routes generate local demonstration keys and proofs. They are not a custody product, an exchange attestation, or evidence about any sampled exchange.
- **NLP limits:** regex and TF-IDF results identify candidate wording and offsets for human review; they can miss paraphrases, produce false positives, and do not determine legal meaning.

## Code quality

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
pre-commit install
pre-commit run --all-files
# Optional type check: the mypy hook is configured for manual execution.
pre-commit run mypy --hook-stage manual --all-files
```

Keep code and data changes narrow and review score/deduction changes as research-data revisions, not software refactors.
