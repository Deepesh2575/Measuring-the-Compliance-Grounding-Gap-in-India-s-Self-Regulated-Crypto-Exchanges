# Measuring the Compliance-Grounding Gap in India's Self-Regulated Crypto Exchanges

Empirical audit of 7 major INR-dealing centralized cryptocurrency exchanges (**CoinDCX**, **WazirX**, **ZebPay**, **Unocoin**, **CoinSwitch**, **Mudrex**, and **Delta Exchange India**) combining:
1. **Ordekian et al. (2025)** — 85-criterion MiCA/DORA legal-empirical benchmark (53 statutory + 32 practice-based across 4 pillars), mapped to India's PMLA/FIU-IND, FEMA, IT Act/CERT-In, DPDP Act, and BWA-SRB landscape.
2. **Yavas & Brömme (2026)** — 25 Blockchain-Specific Cybersecurity Controls (`BCMS-01`–`BCMS-25`) and 4-step incident coding applied to 11 verified 2024–2026 Indian exchange incidents.
3. **Adhikari et al.** — Information-theoretic Compliance-Grounding metrics ($\Delta_{CG}$, $M_{audit}$, $\text{FCR}$) with 10,000-iteration bootstrap confidence intervals and CBOM telemetry recommendations.

## Repository Structure
- `data/layer1_docs/` — Archived public T&Cs, security disclosures, privacy policies, risk disclosures, and AML/trading policies (including original S3 PDFs in `pdfs/`) collected from the Indian exchanges.
- `data/layer1_source_manifest.csv` — Complete provenance manifest of archived URLs, capture dates, and status (noting Cloudflare HTTP 403 gating on `unocoin.com`).
- `data/ordekian_85_criteria.csv` — Master 85-criterion rubric mapped to Indian statutory/self-regulatory equivalents.
- `data/layer1_exchange_scores.csv` — 4-state (`✓`, `(✓)`, `(✗)`, `✗`) and binary alignment coding across all 7 exchanges $\times$ 85 criteria.
- `data/layer2_incidents_2024_2026.csv` — 11 curated 2024–2026 Indian exchange custody, vendor, liquidity, and FEMA enforcement incidents, including explicit fields for affected systems, networks, forensic artifacts, direct URLs, capture dates, and evidence modality (unknown traceability data are marked for manual collection).
- `data/bcms_25_controls_mapping.csv` — Primary/secondary relevance mapping of all 25 BCMS controls across the 11 verified incidents.
- `analysis/build_corpus_and_workbook.py` — Generates the structured CSVs and formula-linked Excel coding workbook (including `Layer1_Source_Provenance` and `InterRater_20_Sample` sheets).
- `analysis/verify_layer1_evidence.py` — Extracts verbatim quote & line-number evidence into `deliverables/layer1_evidence_audit.csv`.
- `analysis/benchmark_nlp_agreement.py` — Benchmarks the automated T&C NLP analyzer against human Layer 1 coding into `deliverables/nlp_vs_human_agreement.csv`.
- `analysis/compliance_grounding_audit.py` — Computes $S_{comp}$, $S_{resil}$, $\Delta_{CG}$, $M_{audit}$, $\text{FCR}$, correlations, 10,000-iteration bootstrap 95% CIs, sensitivity checks, and 300 DPI figures.
- `deliverables/India_Crypto_Compliance_Audit_Workbook.xlsx` — Multi-sheet Excel coding and scoring workbook.
- `deliverables/` — Generated summary tables (`exchange_summary.csv`, `pillar_summary.csv`, `bcms_summary.csv`, `audit_results.json`).
- `figures/` — Publication-ready figures (`.png` and `.pdf`).
- `paper/` — Complete manuscript (`main.tex`, `references.bib`, and `paper.md`).

## Reproducibility (Empirical Scripts)
```powershell
uv venv .venv
uv pip install --python .venv\Scripts\python.exe pandas numpy scipy openpyxl matplotlib pypdf requests beautifulsoup4
.venv\Scripts\python.exe analysis\build_corpus_and_workbook.py
.venv\Scripts\python.exe analysis\compliance_grounding_audit.py
```

---

## CryptoGuard Audit: Full-Stack Compliance-Grounding & Resilience Auditor

A two-tier FastAPI + SQLite + Tailwind/Chart.js web application implementing all 6 modules of the automated auditor across the 7 Indian exchanges (**CoinDCX**, **WazirX**, **ZebPay**, **Unocoin**, **CoinSwitch**, **Mudrex**, **Delta Exchange India**):

- `app/scanners/tc_analyzer.py` — **Layer 1**: Automated 85-Criteria MiCA/DORA T&C Analyzer (regex + TF-IDF NLP classifier + red-flag extractor).
- `app/scanners/cbom_scanner.py` — **Layer 2A**: Public Endpoint TLS & CycloneDX 1.6 CBOM Scanner (`ssl` + `cryptography` + `jsonschema` validation + algorithmic sunset policy).
- `app/scanners/incident_tracker.py` — **Layer 2B**: Multi-Source ($\ge 2$ independent URLs) Incident & BCMS-01..BCMS-25 Tracker with automatic venue/date-window deduplication.
- `app/zkp/internal_agent.py` & `app/zkp/zk_prover.py` — **Tier 2**: Mock Exchange Internal Agent + Pedersen Commitment & Schnorr Sigma Range/Boolean ZKP Verifier.
- `app/analytics/engine.py` — $\Delta_{CG}$, $M_{audit}$, $\text{FCR}$, ROC/AUC (`scikit-learn`), Algorithmic Sunset, and Liability Attributability Engine (Safe Harbor Override).
- `frontend/index.html` & `frontend/app.js` — Interactive 4-tab Dashboard (Overview, Exchange Detail, Layer 1 T&C Analyzer, Tier-2 ZKP Verifier).

### Setup & Run
```powershell
uv pip install --python .venv\Scripts\python.exe fastapi "uvicorn[standard]" sqlalchemy pydantic cryptography jsonschema scikit-learn httpx pytest python-multipart
.\.venv\Scripts\python.exe -m app.seed
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```
Open http://127.0.0.1:8000 in your browser (or http://127.0.0.1:8000/docs for Swagger UI).

### Run Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### Sample API Calls
```powershell
# 1. Portfolio analytics (Delta_CG, M_audit, FCR, ROC/AUC)
curl.exe http://127.0.0.1:8000/api/analytics/overview

# 2. Layer 1 T&C analysis
curl.exe -X POST http://127.0.0.1:8000/api/layer1/analyze -H "Content-Type: application/json" -d "{\"text\":\"FIU-IND registered exchange. User assets are held in an omnibus wallet. Force majeure includes cyberattacks and hacks.\"}"

# 3. Layer 2A CycloneDX 1.6 CBOM scan
curl.exe -X POST http://127.0.0.1:8000/api/layer2/scan-cbom -H "Content-Type: application/json" -d "{\"hostname\":\"api.coindcx.com\",\"exchange_slug\":\"coindcx\"}"

# 4. Tier 2 ZKP simulation & verification (8-year legacy backup key failure)
curl.exe -X POST "http://127.0.0.1:8000/api/zkp/simulate?auto_verify=true" -H "Content-Type: application/json" -d "{\"exchange_slug\":\"unocoin\",\"max_key_age_days\":2920,\"cold_storage_pct\":88.0}"
```

## Supplemental Research Audit Deliverables
- `deliverables/archive_completeness.csv` and `deliverables/archive_completeness.md` — document-level archive inventory, including capture gaps and pillar relevance.
- `deliverables/liability_force_majeure_evidence.csv` — liability and force-majeure spot-check quotes and coding.
- `deliverables/incident_deduction_rationale.csv` — incident-by-incident pillar deduction rationales.
- `deliverables/data_provenance_coding_reliability.md` — audit caveats, score reconciliation warning, suggested reliability protocol, paper-ready provenance paragraph, and remaining manual work.

These supplements flag missing primary evidence and an `ORD-37` source-text/score reconciliation issue; they do not silently alter the existing exchange scores.

The manuscript also includes a blockchain-specific cybersecurity subsection distinguishing custody/key lifecycle and off-chain/vendor events from liquidity disruptions and regulatory searches. The incident ledger does not yet contain transaction-level forensic artifacts for independent on-chain analysis.
