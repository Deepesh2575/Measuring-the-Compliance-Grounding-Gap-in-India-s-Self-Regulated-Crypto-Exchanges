# Research Audit Results

## Exchange Scores

| Exchange | Aligned / 85 | S_comp (%) | Statutory / 53 (%) | Practice / 32 (%) | Incidents | Loss (USD) | S_resil (%) | Delta_CG L2 | Delta_CG Scalar | Signed Gap |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CoinDCX | 48 | 56.47 | 62.26 | 46.88 | 5 | 59,990,000 | 43.75 | 0.5476 | 0.1272 | 0.1272 |
| WazirX | 46 | 54.12 | 60.38 | 43.75 | 2 | 230,000,000 | 46.25 | 0.0983 | 0.0787 | 0.0787 |
| ZebPay | 47 | 55.29 | 60.38 | 46.88 | 1 | 0 | 88.75 | 0.4792 | 0.3346 | -0.3346 |
| Unocoin | 39 | 45.88 | 45.28 | 46.88 | 1 | 200,000 | 77.50 | 0.4553 | 0.3162 | -0.3162 |
| CoinSwitch | 41 | 48.24 | 54.72 | 37.50 | 0 | 0 | 100.00 | 0.6107 | 0.5176 | -0.5176 |
| Mudrex | 42 | 49.41 | 54.72 | 40.62 | 1 | 0 | 87.50 | 0.6447 | 0.3809 | -0.3809 |
| Delta Exchange India | 43 | 50.59 | 56.60 | 40.62 | 1 | 0 | 87.50 | 0.6031 | 0.3691 | -0.3691 |
| Mean / Total | 43.71 | 51.43 | 56.33 | 43.30 | 11 total | 290,190,000 | 75.89 | 0.4913 mean | 0.3035 mean | - |

## Four-Pillar Scores

| Pillar | Criteria | Mean S_comp (%) | SD S_comp | Mean S_resil (%) | SD S_resil | Mean Absolute Gap |
|---|---:|---:|---:|---:|---:|---:|
| Institutional Legitimacy | 9 | 87.30 | 10.00 | 75.00 | 25.00 | 21.83 |
| Operational Risk Management | 23 | 26.71 | 10.17 | 69.29 | 38.56 | 55.13 |
| Exchange Liability | 11 | 18.18 | 5.25 | 87.86 | 26.12 | 69.68 |
| Incident Management & Disclosure | 42 | 65.99 | 4.71 | 71.43 | 32.24 | 25.51 |

## Aggregate Metrics

- Mean S_comp: 51.43%, SD 3.94
- Mean S_resil: 75.89%, SD 22.10
- Mean Delta_CG L2: 0.4913
- Delta_CG L2 95% bootstrap CI: [0.3501, 0.5953]
- Mean Delta_CG scalar: 0.3035
- Delta_CG scalar 95% bootstrap CI: [0.1973, 0.4034]
- H(S): 0.8631 bits
- H(S | C): 0.5714 bits
- I(S; C): 0.2917 bits
- M_audit: 0.6620
- M_audit 95% bootstrap CI: [0.0000, 0.9417]
- Exact FCR: 2.5000
- Smoothed FCR: 2.0000
- FCR 95% bootstrap CI: [1.0286, 10.0000]
- P(C=1 | vulnerable): 1.0000
- P(C=1 | resilient): 0.4000
- Pearson r: -0.5950, p = 0.1587
- Pearson r 95% bootstrap CI: [-0.9842, 0.6206]
- Spearman rho: -0.3784, p = 0.4026

## Sensitivity Checks

- Strict zero-incident resilience: M_audit = 0.6652
- Strict zero-incident resilience: FCR smoothed = 2.5714 (exact undefined: P(C=1 | resilient) = 0.0)
- 55% compliance threshold: M_audit = 0.9285
- 55% compliance threshold: FCR exact = 2.5000; smoothed = 2.0000
- Three-state discretization: M_audit = 0.6999

## Top BCMS Controls

| Control | Description | Incidents |
|---|---|---:|
| BCMS-22 | Blockchain governance and compliance | 11 |
| BCMS-01 | Blockchain-specific threat analysis and risk management | 11 |
| BCMS-21 | Security of third-party service integration | 9 |
| BCMS-05 | Audit and monitoring systems for blockchain transactions | 8 |
| BCMS-15 | Incident response for blockchain-specific attacks | 8 |
| BCMS-19 | Secure design of blockchain architectures | 8 |
| BCMS-13 | Security policies for off-chain data | 7 |
| BCMS-16 | Access controls for blockchain administrators | 7 |
| BCMS-04 | Cryptographic key management | 4 |
| BCMS-09 | Protection of user wallets | 4 |

## Generated Files

- `deliverables/India_Crypto_Compliance_Audit_Workbook.xlsx`
- `deliverables/exchange_summary.csv`
- `deliverables/pillar_summary.csv`
- `deliverables/bcms_summary.csv`
- `deliverables/audit_results.json`
- `figures/fig1_compliance_vs_resilience.pdf`
- `figures/fig2_four_pillar_heatmap.pdf`
- `figures/fig3_bcms_incident_matrix.pdf`
- `figures/fig4_bootstrap_masking_sensitivity.pdf`
