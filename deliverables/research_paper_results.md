# Research Audit Results

## Exchange Scores

| Exchange | Aligned / 85 | S_comp (%) | Statutory / 53 (%) | Practice / 32 (%) | Incidents | Loss (USD) | S_resil (%) | Delta_CG L2 | Delta_CG Scalar | Signed Gap |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CoinDCX | 51 | 60.00 | 64.15 | 53.12 | 5 | 59,990,000 | 43.75 | 0.5662 | 0.1625 | 0.1625 |
| WazirX | 45 | 52.94 | 56.60 | 46.88 | 2 | 230,000,000 | 46.25 | 0.0919 | 0.0669 | 0.0669 |
| ZebPay | 49 | 57.65 | 60.38 | 53.12 | 1 | 0 | 88.75 | 0.4583 | 0.3110 | -0.3110 |
| Unocoin | 40 | 47.06 | 45.28 | 50.00 | 1 | 200,000 | 77.50 | 0.4451 | 0.3044 | -0.3044 |
| CoinSwitch | 44 | 51.76 | 56.60 | 43.75 | 0 | 0 | 100.00 | 0.5743 | 0.4824 | -0.4824 |
| Mudrex | 44 | 51.76 | 56.60 | 43.75 | 1 | 0 | 87.50 | 0.6162 | 0.3574 | -0.3574 |
| Delta Exchange India | 41 | 48.24 | 56.60 | 34.38 | 1 | 0 | 87.50 | 0.6322 | 0.3926 | -0.3926 |
| Mean / Total | 44.86 | 52.77 | 56.60 | 46.43 | 11 total | 290,190,000 | 75.89 | 0.4835 mean | 0.2967 mean | - |

## Four-Pillar Scores

| Pillar | Criteria | Mean S_comp (%) | SD S_comp | Mean S_resil (%) | SD S_resil | Mean Absolute Gap |
|---|---:|---:|---:|---:|---:|---:|
| Institutional Legitimacy | 9 | 87.30 | 10.00 | 75.00 | 25.00 | 21.83 |
| Operational Risk Management | 23 | 29.19 | 12.48 | 69.29 | 38.56 | 53.88 |
| Exchange Liability | 11 | 19.48 | 6.27 | 87.86 | 26.12 | 68.38 |
| Incident Management & Disclosure | 42 | 67.01 | 4.85 | 71.43 | 32.24 | 25.17 |

## Aggregate Metrics

- Mean S_comp: 52.77%, SD 4.68
- Mean S_resil: 75.89%, SD 22.10
- Mean Delta_CG L2: 0.4835
- Delta_CG L2 95% bootstrap CI: [0.3408, 0.5878]
- Mean Delta_CG scalar: 0.2967
- Delta_CG scalar 95% bootstrap CI: [0.1969, 0.3883]
- H(S): 0.8631 bits
- H(S | C): 0.6935 bits
- I(S; C): 0.1696 bits
- M_audit: 0.8035
- M_audit 95% bootstrap CI: [0.4560, 1.0000]
- Exact FCR: 1.6667
- Smoothed FCR: 1.4286
- FCR 95% bootstrap CI: [0.9091, 3.5000]
- P(C=1 | vulnerable): 1.0000
- P(C=1 | resilient): 0.6000
- Pearson r: -0.4394, p = 0.3240
- Pearson r 95% bootstrap CI: [-0.8952, 0.7020]
- Spearman rho: -0.2455, p = 0.5957

## Sensitivity Checks

- Strict zero-incident resilience: M_audit = 0.8715
- Strict zero-incident resilience: FCR exact = 0.6667; smoothed = 0.8571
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
