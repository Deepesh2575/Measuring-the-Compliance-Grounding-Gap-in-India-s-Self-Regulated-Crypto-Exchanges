"""
Build the complete structured datasets and formatted Excel coding workbook for:
'Measuring the Compliance-Grounding Gap in India's Self-Regulated Crypto Exchanges:
 An Empirical Audit Using MiCA, DORA, and Blockchain-Specific Security Controls'

Generates:
  - data/ordekian_85_criteria.csv
  - data/layer1_exchange_scores.csv
  - data/layer2_incidents_2024_2026.csv
  - data/bcms_25_controls_mapping.csv
  - deliverables/India_Crypto_Compliance_Audit_Workbook.xlsx
"""

import logging
from pathlib import Path

import pandas as pd
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
DELIV_DIR = ROOT / "deliverables"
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

# ---------------------------------------------------------------------------
# 1. ORDEKIAN ET AL. (2025) 85 CRITERIA MAPPED TO INDIA'S REGULATORY CONTEXT
# Format: (id, pillar, sub_category, criterion_name, mica_dora_ref,
#          req_type, polarity, indian_mapping)
# Polarity:
#   "Positive" -> Present (1) = aligned; Absent (0) = missing/non-compliant
#   "Adverse"  -> Present in T&Cs = contradicted/non-compliant (0);
#                 Explicitly absent / avoided = aligned (1)
# Counts: 9 + 23 + 11 + 42 = 85 total (53 Statutory_53 + 32 Practice_32)
# ---------------------------------------------------------------------------
CRITERIA_85 = [
    # --- PILLAR 1: Institutional Legitimacy (9 criteria: 7 Statutory, 2 Practice) ---
    ("ORD-01", "Institutional Legitimacy", "Basic Requirements", "Identifiable Legal Person", "MiCA Art. 59(1)", "Statutory_53", "Positive", "PMLA Sec. 2(1)(wa) / Companies Act / LLP Act entity disclosure"),
    ("ORD-02", "Institutional Legitimacy", "Basic Requirements", "Unidentifiable Legal Person", "MiCA Art. 59(1)", "Statutory_53", "Adverse", "Opaque shell/offshore operator without identifiable Indian entity (FEMA/PMLA risk)"),
    ("ORD-03", "Institutional Legitimacy", "Basic Requirements", "Detailed Physical Address - Stated", "MiCA Arts. 59(2), 62(2)", "Statutory_53", "Positive", "Registered Indian office address (RoC / MCA / T&Cs disclosure)"),
    ("ORD-04", "Institutional Legitimacy", "Basic Requirements", "Broad Physical Location - Stated", "MiCA Arts. 59(2), 62(2)", "Statutory_53", "Adverse", "City/country-only location without street/registered office detail"),
    ("ORD-05", "Institutional Legitimacy", "Basic Requirements", "Contact Information - Stated", "MiCA Art. 62(2)", "Statutory_53", "Positive", "Verifiable grievance officer / support email & escalation channel (IT Rules / Consumer Protection)"),
    ("ORD-06", "Institutional Legitimacy", "Basic Requirements", "Applicable Law - Stated", "MiCA Arts. 70(4)(a), 75(1)(g)", "Statutory_53", "Positive", "Explicit governing law & Indian court/arbitration jurisdiction clause"),
    ("ORD-07", "Institutional Legitimacy", "Licensing", "Licensed as Exchange (FIU-IND / Statutory Registration)", "MiCA Arts. 59(1)(a), 62(1)", "Statutory_53", "Positive", "FIU-IND Reporting Entity registration under PMLA (note: AML perimeter only, no prudential license)"),
    ("ORD-08", "Institutional Legitimacy", "Licensing", "Licensed as Exchange - Multiple / Cross-Border", "Practice-based", "Practice_32", "Positive", "Additional foreign VASP/exchange registrations (e.g., AUSTRAC, Lithuania/EU VASP)"),
    ("ORD-09", "Institutional Legitimacy", "Licensing", "Security Certificate - Stated (ISO 27001 / SOC 2)", "MiCA Recital(81), Arts. 68(7)-(8)", "Practice_32", "Positive", "ISO/IEC 27001:2022, SOC 2 Type II, or CERT-In empanelled audit attestation"),

    # --- PILLAR 2: Operational Risk Management (23 criteria: 13 Statutory, 10 Practice) ---
    ("ORD-10", "Operational Risk Management", "Security Measures", "Penetration Testing", "DORA Arts. 24, 25(1)", "Statutory_53", "Positive", "CERT-In 2022 / BWA SRB vulnerability assessment & penetration testing (VAPT) disclosures"),
    ("ORD-11", "Operational Risk Management", "Security Measures", "Bug Bounty Program", "DORA Art. 25(1)", "Statutory_53", "Positive", "Public Vulnerability Disclosure Policy (VDP) / Bug Bounty (HackerOne, BugBase, HackenProof)"),
    ("ORD-12", "Operational Risk Management", "Security Measures", "Anomaly Detection / 24x7 Monitoring", "DORA Arts. 10, 17, 25", "Statutory_53", "Positive", "Real-time transaction/signing anomaly detection & CERT-In log monitoring"),
    ("ORD-13", "Operational Risk Management", "Security Measures", "DDoS Countermeasures", "DORA Arts. 8, 10, 11, 17", "Statutory_53", "Positive", "Explicit DDoS mitigation & network availability resilience controls"),
    ("ORD-14", "Operational Risk Management", "Security Measures", "Past Compromises Review / Lessons Learned", "DORA Art. 13", "Statutory_53", "Positive", "Public post-mortem & remediation review disclosures after past incidents"),
    ("ORD-15", "Operational Risk Management", "Security Measures", "Independent Security / PoR Audit", "DORA Arts. 5(2), 6(6)", "Statutory_53", "Positive", "Periodic third-party security or ICAI SRS 4400 Proof-of-Reserves audit"),
    ("ORD-16", "Operational Risk Management", "Security Measures", "Personnel Background Check", "MiCA Arts. 62(3)(a), 68(1)", "Statutory_53", "Positive", "Employee vetting / insider threat screening policy disclosure"),
    ("ORD-17", "Operational Risk Management", "Security Measures", "In-Office Security Policy", "DORA Art. 9(4)", "Statutory_53", "Positive", "Endpoint hardening, disk encryption, and physical/in-office security disclosures"),
    ("ORD-18", "Operational Risk Management", "Security Measures", "Role-Based Access Control (RBAC)", "DORA Arts. 6(2), 9(4)", "Statutory_53", "Positive", "Dual control, privileged access governance & RBAC disclosures"),
    ("ORD-19", "Operational Risk Management", "Wallet Custody Policies", "Fund Segregation (Exchange vs. User)", "MiCA Arts. 70(1), 70(3), 75(7)", "Statutory_53", "Positive", "Explicit separation of exchange corporate assets from customer VDA/INR funds"),
    ("ORD-20", "Operational Risk Management", "Wallet Custody Policies", "Omnibus Account Disclosure", "MiCA Arts. 70(1), 70(3), 75(7)", "Practice_32", "Adverse", "Pooled/omnibus wallet model without per-user on-chain segregation (insolvency/commingling risk)"),
    ("ORD-21", "Operational Risk Management", "Wallet Custody Policies", "Hot and Cold Wallets Architecture", "MiCA Arts. 75(1), 75(3)", "Statutory_53", "Positive", "Disclosed hybrid hot/cold custody segregation policy"),
    ("ORD-22", "Operational Risk Management", "Wallet Custody Policies", "Portion Stored Offline Stated (%)", "MiCA Arts. 75(1), 75(3)", "Practice_32", "Positive", "Quantitative cold-storage share disclosed (e.g., >90% offline)"),
    ("ORD-23", "Operational Risk Management", "Securing Wallets", "Wallet (Cold) - Air-Gapped", "MiCA Arts. 70(1), 75(1), 75(3)", "Practice_32", "Positive", "Air-gapped offline signing/cold storage disclosed"),
    ("ORD-24", "Operational Risk Management", "Securing Wallets", "Wallet - Multisignature", "MiCA Arts. 70(1), 75(1), 75(3)", "Practice_32", "Positive", "M-of-N multisig wallet governance disclosed"),
    ("ORD-25", "Operational Risk Management", "Securing Wallets", "Wallet (Cold) - Encryption (Any)", "MiCA Arts. 70(1), 75(1), 75(3)", "Practice_32", "Positive", "Cryptographic encryption (e.g., AES-256) of wallet keys/cold storage"),
    ("ORD-26", "Operational Risk Management", "Securing Wallets", "Wallet - Processor Protection (HSM / TEE)", "MiCA Arts. 70(1), 75(1), 75(3)", "Practice_32", "Positive", "Hardware Security Modules (HSM) or Trusted Execution Environments (TEE)"),
    ("ORD-27", "Operational Risk Management", "Securing Wallets", "Wallet - Offsite Geographically Distributed", "MiCA Arts. 70(1), 75(1), 75(3)", "Practice_32", "Positive", "Geographically distributed key shares / vault locations"),
    ("ORD-28", "Operational Risk Management", "Securing Wallets", "Wallet - Multiparty Computation (MPC)", "MiCA Arts. 70(1), 75(1), 75(3)", "Practice_32", "Positive", "MPC/threshold key-sharding custody (e.g., Fireblocks, BitGo MPC)"),
    ("ORD-29", "Operational Risk Management", "Securing Wallets", "Delay Transactions / Time-Locks", "Practice-based", "Practice_32", "Positive", "Withdrawal cooling-off delays / manual verification thresholds"),
    ("ORD-30", "Operational Risk Management", "Securing Wallets", "Remote Backup Keys Governance", "MiCA Art. 68(7); DORA Arts. 11, 12", "Practice_32", "Positive", "Disclosed key backup, rotation, and recovery governance"),
    ("ORD-31", "Operational Risk Management", "Securing Wallets", "Insurance / Protection Fund - Limited", "MiCA Arts. 67(4)-(6)", "Statutory_53", "Positive", "Disclosed investor protection reserve / limited custody insurance (e.g., CIPF)"),
    ("ORD-32", "Operational Risk Management", "Securing Wallets", "Insurance / Compensation - Explicitly Unavailable", "MiCA Arts. 67(4)-(6)", "Statutory_53", "Adverse", "Explicit T&C disclaimer stating zero deposit insurance / zero protection fund"),

    # --- PILLAR 3: Exchange Liability (11 criteria: 11 Statutory, 0 Practice) ---
    ("ORD-33", "Exchange Liability", "Disclaiming Liability", "Reasonable Efforts to Operate/Maintain Service", "MiCA Recital(81), Art. 68(7); DORA Arts. 9, 11, 12", "Statutory_53", "Positive", "Contractual commitment to commercially reasonable / best-effort security controls"),
    ("ORD-34", "Exchange Liability", "Disclaiming Liability", "Not Liable - Service Performance / Outages", "MiCA Recital(83), Art. 75(8)", "Statutory_53", "Adverse", "Blanket exclusion of liability for platform downtime, delays, or technical malfunctions"),
    ("ORD-35", "Exchange Liability", "Disclaiming Liability", "Not Liable - Cybercrime / Hacking Theft", "MiCA Recital(83), Art. 75(8)", "Statutory_53", "Adverse", "Exclusion of exchange liability for theft of VDA/funds via hacking or malware"),
    ("ORD-36", "Exchange Liability", "Disclaiming Liability", "Not Liable - Data Breach / Data Loss", "MiCA Recital(83), Art. 75(8); DORA Arts. 18, 50-52", "Statutory_53", "Adverse", "Exclusion of liability for user PII/KYC data breach (tension with DPDP Act 2023)"),
    ("ORD-37", "Exchange Liability", "Disclaiming Liability", "Force Majeure - Security Breaches / Cyberattacks", "MiCA Recital(83), Art. 75(8); DORA Arts. 18, 50-52", "Statutory_53", "Adverse", "Classifying cyberattacks/hacks/3rd-party failures as Force Majeure (Indian Contract Act Sec. 56)"),
    ("ORD-38", "Exchange Liability", "Disclaiming Liability", "Not Liable - Unauthorised Access", "MiCA Recital(83), Art. 75(8); DORA Art. 6", "Statutory_53", "Adverse", "Exclusion of liability for unauthorized account/API access regardless of platform controls"),
    ("ORD-39", "Exchange Liability", "Disclaiming Liability", "User Liable - Any Account Activity", "MiCA Recital(83), Art. 75(8)", "Statutory_53", "Adverse", "Strict user assumption of all risk for any activity on account"),
    ("ORD-40", "Exchange Liability", "Accepting Liability", "Accept Liability - Conditional (Capped / Gross Negligence)", "MiCA Recital(83), Art. 75(8)", "Statutory_53", "Positive", "Narrow liability accepted only up to fee cap (e.g., 3-6 months fees) or wilful default"),
    ("ORD-41", "Exchange Liability", "Accepting Liability", "Accept Liability - Theft if Exchange Negligent", "MiCA Recital(83), Art. 75(8)", "Statutory_53", "Positive", "Express contractual acceptance of asset theft liability upon exchange negligence"),
    ("ORD-42", "Exchange Liability", "Accepting Liability", "Accept Liability - Loss of MoA Control if Exchange Negligent", "MiCA Recital(83), Art. 75(8)", "Statutory_53", "Positive", "Express liability for loss of private keys / Means of Access (MoA) under exchange control"),
    ("ORD-43", "Exchange Liability", "Accepting Liability", "Conditional Refund Granted - Unauthorised Transactions", "MiCA Recital(83), Art. 75(8)", "Statutory_53", "Positive", "Contractual refund/reimbursement policy for unauthorized transactions"),

    # --- PILLAR 4: Incident Management & Disclosure (42 criteria: 22 Statutory, 20 Practice) ---
    ("ORD-44", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Allow Account Access Control to 3rd Party - Prohibited", "Practice-based", "Practice_32", "Positive", "Prohibition on sharing account access/credentials with unauthorized third parties"),
    ("ORD-45", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Account Only Used by User", "Practice-based", "Practice_32", "Positive", "Personal non-transferable account usage requirement (PMLA KYC integrity)"),
    ("ORD-46", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "User Must Notify Exchange of Unauthorized Access", "Practice-based", "Practice_32", "Positive", "Mandatory prompt user notification of suspected account compromise"),
    ("ORD-47", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Help/Gain Unauthorized Access - Prohibited", "DORA Arts. 5, 6", "Statutory_53", "Positive", "Prohibition on facilitating unauthorized access to accounts/systems (IT Act Sec. 43/66)"),
    ("ORD-48", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Violate Exchange Computers - Prohibited", "DORA Arts. 5, 6", "Statutory_53", "Positive", "Prohibition on malware, DDoS, or interfering with platform ICT systems"),
    ("ORD-49", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Scraping Website - Prohibited", "DORA Arts. 5, 6", "Statutory_53", "Positive", "Prohibition on automated scraping/harvesting of exchange systems"),
    ("ORD-50", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Fraud - Prohibited", "MiCA Art. 75(3)", "Statutory_53", "Positive", "Explicit prohibition on fraudulent activity under T&Cs"),
    ("ORD-51", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Market Abuse - Prohibited", "MiCA Recital(81), Art. 76(7)", "Statutory_53", "Positive", "Prohibition on wash trading, spoofing, or market manipulation (BWA SRB fair trading)"),
    ("ORD-52", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Terrorist Financing - Prohibited", "MiCA Recital(77), Art. 64(1)", "Statutory_53", "Positive", "Explicit UAPA / CFT prohibition in T&Cs / AML policy"),
    ("ORD-53", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Money Laundering - Prohibited", "MiCA Recital(77), Art. 64(1)", "Statutory_53", "Positive", "Explicit PMLA 2002 anti-money laundering prohibition"),
    ("ORD-54", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Cryptocurrency Mixers - Prohibited", "Practice-based", "Practice_32", "Positive", "Explicit prohibition on privacy coins/mixers/tumblers"),
    ("ORD-55", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Underground Markets / Darknet - Prohibited", "Practice-based", "Practice_32", "Positive", "Explicit prohibition on darknet market / sanctioned entity flows"),
    ("ORD-56", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Damaging Exchange's Interest - Prohibited", "Practice-based", "Practice_32", "Positive", "Catch-all prohibition on reputational or operational harm to exchange"),
    ("ORD-57", "Incident Management & Disclosure", "Ex Ante Conduct Restrictions", "Any Illegal Activity - Prohibited", "Practice-based", "Practice_32", "Positive", "Broad prohibition on violating any applicable Indian/foreign law"),
    ("ORD-58", "Incident Management & Disclosure", "Ex Post Enforcement: Direct", "Account Control - Security Concern", "MiCA Art. 68(7); DORA Arts. 11, 12", "Statutory_53", "Positive", "Exchange right to freeze/lock accounts upon suspected security threat"),
    ("ORD-59", "Incident Management & Disclosure", "Ex Post Enforcement: Direct", "Discontinue/Suspend Platform - Security Breach", "MiCA Art. 68(7); DORA Arts. 11, 12", "Statutory_53", "Positive", "Exchange right to halt trading/withdrawals during a platform security breach"),
    ("ORD-60", "Incident Management & Disclosure", "Ex Post Enforcement: Direct", "Account Control - Platform Malfunction", "MiCA Art. 68(7); DORA Arts. 11, 12", "Statutory_53", "Positive", "Right to restrict accounts/orders during technical malfunction or outage"),
    ("ORD-61", "Incident Management & Disclosure", "Ex Post Enforcement: Direct", "Account Control - ToS/Law Violation", "Practice-based", "Practice_32", "Positive", "Unilateral account suspension/termination for ToS or PMLA/FEMA breach"),
    ("ORD-62", "Incident Management & Disclosure", "Ex Post Enforcement: Direct", "Transaction Control - ToS/Law Violation", "Practice-based", "Practice_32", "Positive", "Unilateral cancellation/blocking of suspicious transactions"),
    ("ORD-63", "Incident Management & Disclosure", "Ex Post Enforcement: Direct", "Service Use Control - ToS/Law Violation", "Practice-based", "Practice_32", "Positive", "Restriction of leverage/futures/withdrawal features upon compliance trigger"),
    ("ORD-64", "Incident Management & Disclosure", "Ex Post Enforcement: Direct", "Withhold Funds", "Practice-based", "Practice_32", "Positive", "Discretionary retention/sequestration of user fiat/VDA pending investigation"),
    ("ORD-65", "Incident Management & Disclosure", "Ex Post Enforcement: Indirect", "Warn All Users", "Practice-based", "Practice_32", "Positive", "Issuing platform-wide security/phishing advisories to all users"),
    ("ORD-66", "Incident Management & Disclosure", "Ex Post Enforcement: Indirect", "Warn Violators", "Practice-based", "Practice_32", "Positive", "Formal warning notices prior to account restriction"),
    ("ORD-67", "Incident Management & Disclosure", "Ex Post Enforcement: Indirect", "Publish Violations / Enforcement", "MiCA Art. 94(3)", "Statutory_53", "Positive", "Public disclosure of compliance/security enforcement actions"),
    ("ORD-68", "Incident Management & Disclosure", "Ex Post Enforcement: Indirect", "Delete Violations / Content", "MiCA Art. 94(3)", "Statutory_53", "Positive", "Right to remove non-compliant orders/content/accounts"),
    ("ORD-69", "Incident Management & Disclosure", "Ex Post Public Authorities", "Notify Authorities (Proactive)", "Practice-based", "Practice_32", "Positive", "Proactive STR/incident reporting to FIU-IND, CERT-In (6h mandate), LEA"),
    ("ORD-70", "Incident Management & Disclosure", "Ex Post Public Authorities", "Response - Share Information", "MiCA Arts. 94(1), 94(3)", "Statutory_53", "Positive", "Sharing KYC/transaction logs with FIU-IND, ED, I4C, courts upon order"),
    ("ORD-71", "Incident Management & Disclosure", "Ex Post Public Authorities", "Response - Freeze/Sequestrate Funds", "MiCA Arts. 94(1), 94(3)", "Statutory_53", "Positive", "Freezing VDA/INR balances upon LEA / ED / FIU directive"),
    ("ORD-72", "Incident Management & Disclosure", "Ex Post Public Authorities", "Response - Action on Account", "MiCA Art. 94", "Statutory_53", "Positive", "Closing or restricting accounts pursuant to regulatory/judicial order"),
    ("ORD-73", "Incident Management & Disclosure", "Ex Post Public Authorities", "Will Not Inform User of Authority Cooperation", "Practice-based", "Practice_32", "Positive", "Anti-tipping-off clause (PMLA Sec. 12 / FIU-IND confidentiality)"),
    ("ORD-74", "Incident Management & Disclosure", "Ex Post Public Authorities", "Will Inform User - Unless Prevented by Law", "Practice-based", "Practice_32", "Positive", "Conditional user notice of legal requests unless legally gagged"),
    ("ORD-75", "Incident Management & Disclosure", "Ex Post Public Authorities", "Will Inform User - Unless Security Reasons", "Practice-based", "Practice_32", "Positive", "Conditional user notice unless security investigation requires secrecy"),
    ("ORD-76", "Incident Management & Disclosure", "Ex Post Public Authorities", "Best Security Measures Commitment", "MiCA Recitals(13), (45)", "Statutory_53", "Positive", "General commitment to industry-best cybersecurity standards (IT Act Sec. 43A)"),
    ("ORD-77", "Incident Management & Disclosure", "Ex Post Public Authorities", "Adhere to Standards and Laws", "MiCA Recital(6)", "Statutory_53", "Positive", "Explicit commitment to comply with applicable Indian statutory/regulatory rules"),
    ("ORD-78", "Incident Management & Disclosure", "Ex Post Cyber Notification", "Will Notify - Account Security Risk", "DORA Arts. 14, 17, 19", "Statutory_53", "Positive", "Mandatory notification to user upon individual account/data breach (DPDP Act Sec. 8(6))"),
    ("ORD-79", "Incident Management & Disclosure", "Ex Post Cyber Notification", "May Notify - Account Security Risk", "Practice-based", "Practice_32", "Positive", "Discretionary ('may notify') account/data breach notification clause"),
    ("ORD-80", "Incident Management & Disclosure", "Ex Post Cyber Notification", "Will Notify - Platform Security Risk", "DORA Arts. 14, 17, 19", "Statutory_53", "Positive", "Mandatory user notification of platform-wide cyber/custody incident"),
    ("ORD-81", "Incident Management & Disclosure", "Ex Post Cyber Notification", "May Notify - Platform Security Risk", "Practice-based", "Practice_32", "Positive", "Discretionary ('may notify') platform security incident notification"),
    ("ORD-82", "Incident Management & Disclosure", "Ex Post Cyber Notification", "Notify via Public Channels", "DORA Arts. 14, 17", "Statutory_53", "Positive", "Commitment to public incident advisories (status page/blog/X)"),
    ("ORD-83", "Incident Management & Disclosure", "Ex Post Cyber Notification", "Notify Privately (Email / In-App)", "DORA Arts. 14, 17", "Statutory_53", "Positive", "Commitment to direct private notification (email/SMS) to affected users"),
    ("ORD-84", "Incident Management & Disclosure", "Ex Post Cyber Notification", "Will Notify - Account Control for Security Reasons", "DORA Art. 19", "Statutory_53", "Positive", "Mandatory user notice when account is frozen/restricted for security reasons"),
    ("ORD-85", "Incident Management & Disclosure", "Ex Post Cyber Notification", "May Notify - Account Control for Security Reasons", "Practice-based", "Practice_32", "Positive", "Discretionary user notice for security-triggered account controls"),
]

assert len(CRITERIA_85) == 85, f"Expected 85, got {len(CRITERIA_85)}"
assert sum(1 for c in CRITERIA_85 if c[5] == "Statutory_53") == 53
assert sum(1 for c in CRITERIA_85 if c[5] == "Practice_32") == 32

# ---------------------------------------------------------------------------
# 2. LAYER 1 EXCHANGE CODING (7 INDIAN EXCHANGES x 85 CRITERIA)
# Grounded strictly in archived data/layer1_docs/ primary documents.
# Coding convention:
#   For Positive criteria: 1 = Present/Disclosed in Layer 1; 0 = Absent/Not Disclosed
#   For Adverse criteria:  0 = Adverse clause present/confirmed in Layer 1 (contradicted);
#                          1 = Adverse condition explicitly avoided/not triggered
# Symbol column stores Ordekian et al.'s 4-state symbol:
#   Statutory_53: "✓" (aligned) or "✗" (missing/contradicted)
#   Practice_32:  "(✓)" (aligned) or "(✗)" (missing/contradicted)
# ---------------------------------------------------------------------------

# Per-exchange binary alignment vector (85 criteria in ORD-01..ORD-85 order)
# Audited against archived T&Cs, Security pages, Privacy Policies, Risk Disclosures,
# and AML/Trading Policies in data/layer1_docs/ (2026-12-06 baseline + 2026-12-20
# rendered/PDF primary-document verification). Note: Unocoin live domain returned
# HTTP 403 (Cloudflare anti-bot challenge) on 2026-12-20, so Unocoin retains its
# 2026-12-06 ex-ante baseline except ORD-30 (post-hoc disclosure removed).
CODING_MATRIX = {
    "CoinDCX": {
        # Pillar 1 (9): Neblio Tech (coindcx_terms.txt), identifiable=1, unidentifiable=avoided(1), detailed addr=1,
        # broad=avoided(1), contact=1, law=1, FIU-IND(VA00030982)=1, multiple=0, ISO27001:2022=1 (coindcx_security.txt)
        "ORD-01": 1, "ORD-02": 1, "ORD-03": 1, "ORD-04": 1, "ORD-05": 1, "ORD-06": 1, "ORD-07": 1, "ORD-08": 0, "ORD-09": 1,
        # Pillar 2 (23): coindcx_security.txt: VAPT=1, BugBounty=1, Anomaly(24/7)=1, DDoS=0, PastComp=0, PoR/Audit=1,
        # Background=0(user KYC checks only), InOffice=0, RBAC/DualControl=1, FundSeg=0, Omnibus(adverse)=0(coindcx_terms.txt pooling),
        # HotCold=1, PortionOffline=0, AirGap=0, Multisig=1, ColdEnc=1, HSM=0, GeoDist=0, MPC=0(not in archived docs),
        # DelayTx=0, RemoteBackup=0, InsurLtd(CIPF in coindcx_terms.txt 9.x)=1, InsurUnavail(avoided via CIPF)=1
        "ORD-10": 1, "ORD-11": 1, "ORD-12": 1, "ORD-13": 0, "ORD-14": 0, "ORD-15": 1, "ORD-16": 0, "ORD-17": 0, "ORD-18": 1,
        "ORD-19": 0, "ORD-20": 0, "ORD-21": 1, "ORD-22": 0, "ORD-23": 0, "ORD-24": 1, "ORD-25": 1, "ORD-26": 0, "ORD-27": 0,
        "ORD-28": 0, "ORD-29": 0, "ORD-30": 0, "ORD-31": 1, "ORD-32": 1,
        # Pillar 3 (11): coindcx_terms.txt Sec 13 & 18: ReasEfforts=1, disclaimers present(0), ForceMajCyber(Sec 18 explicit)=0,
        # AcceptCond(fee cap 3 months Sec 13.2)=1, AcceptTheftNeg=0, AcceptMoANeg=0, CondRefund=0
        "ORD-33": 1, "ORD-34": 0, "ORD-35": 0, "ORD-36": 0, "ORD-37": 0, "ORD-38": 0, "ORD-39": 0, "ORD-40": 1, "ORD-41": 0, "ORD-42": 0, "ORD-43": 0,
        # Pillar 4 (42): ExAnte(14)
        "ORD-44": 1, "ORD-45": 1, "ORD-46": 1, "ORD-47": 1, "ORD-48": 1, "ORD-49": 1, "ORD-50": 1, "ORD-51": 1, "ORD-52": 1, "ORD-53": 1, "ORD-54": 0, "ORD-55": 0, "ORD-56": 1, "ORD-57": 1,
        # ExPost Direct(7)
        "ORD-58": 1, "ORD-59": 1, "ORD-60": 1, "ORD-61": 1, "ORD-62": 1, "ORD-63": 1, "ORD-64": 1,
        # ExPost Indirect(4)
        "ORD-65": 1, "ORD-66": 0, "ORD-67": 0, "ORD-68": 1,
        # ExPost Authorities(9)
        "ORD-69": 1, "ORD-70": 1, "ORD-71": 1, "ORD-72": 1, "ORD-73": 1, "ORD-74": 0, "ORD-75": 0, "ORD-76": 1, "ORD-77": 1,
        # ExPost Cyber Notification(8): coindcx_terms.txt & coindcx_privacy.txt contain no user cyber/data breach notification promise
        "ORD-78": 0, "ORD-79": 0, "ORD-80": 0, "ORD-81": 0, "ORD-82": 0, "ORD-83": 0, "ORD-84": 0, "ORD-85": 0,
    },
    "WazirX": {
        # Pillar 1 (9): Zanmai Labs Pvt Ltd (wazirx_terms.txt), addr=1, contact=1, law=1, FIU=1, mult=0, ISO=0
        "ORD-01": 1, "ORD-02": 1, "ORD-03": 1, "ORD-04": 1, "ORD-05": 1, "ORD-06": 1, "ORD-07": 1, "ORD-08": 0, "ORD-09": 0,
        # Pillar 2 (23): wazirx_bug_bounty.txt(BugBounty=1), wazirx_privacy.txt Sec 9.2/9.4(Anomaly/monitoring=1, annual audit=1),
        # wazirx_security.txt(BitGo + Jan 2026 Fireblocks MPC=1), wazirx_terms.txt(omnibus=0, no segregation=0, hot/cold/multisig=1)
        "ORD-10": 0, "ORD-11": 1, "ORD-12": 1, "ORD-13": 0, "ORD-14": 1, "ORD-15": 1, "ORD-16": 0, "ORD-17": 0, "ORD-18": 0,
        "ORD-19": 0, "ORD-20": 0, "ORD-21": 1, "ORD-22": 0, "ORD-23": 0, "ORD-24": 1, "ORD-25": 0, "ORD-26": 0, "ORD-27": 0,
        "ORD-28": 1, "ORD-29": 0, "ORD-30": 0, "ORD-31": 0, "ORD-32": 0,
        # Pillar 3 (11): wazirx_terms.txt Sec 3 & 17.3 explicitly disclaim cyberattack/Force Majeure liability(0)
        "ORD-33": 1, "ORD-34": 0, "ORD-35": 0, "ORD-36": 0, "ORD-37": 0, "ORD-38": 0, "ORD-39": 0, "ORD-40": 1, "ORD-41": 0, "ORD-42": 0, "ORD-43": 0,
        # Pillar 4 (42)
        "ORD-44": 1, "ORD-45": 1, "ORD-46": 1, "ORD-47": 1, "ORD-48": 1, "ORD-49": 1, "ORD-50": 1, "ORD-51": 1, "ORD-52": 1, "ORD-53": 1, "ORD-54": 0, "ORD-55": 0, "ORD-56": 1, "ORD-57": 1,
        "ORD-58": 1, "ORD-59": 1, "ORD-60": 1, "ORD-61": 1, "ORD-62": 1, "ORD-63": 1, "ORD-64": 1,
        "ORD-65": 1, "ORD-66": 0, "ORD-67": 0, "ORD-68": 1,
        "ORD-69": 1, "ORD-70": 1, "ORD-71": 1, "ORD-72": 1, "ORD-73": 1, "ORD-74": 0, "ORD-75": 0, "ORD-76": 1, "ORD-77": 1,
        # ExPost Cyber Notification(8): wazirx_privacy.txt Sec 9.4 explicitly commits to informing affected Individuals, DPB & CERT-In
        "ORD-78": 1, "ORD-79": 0, "ORD-80": 0, "ORD-81": 0, "ORD-82": 0, "ORD-83": 1, "ORD-84": 0, "ORD-85": 0,
    },
    "ZebPay": {
        # Pillar 1 (9): zebpay_security.txt & zebpay_legal.txt: Awlencan India & Australia, AUSTRAC=1, ISO27001=1
        "ORD-01": 1, "ORD-02": 1, "ORD-03": 1, "ORD-04": 1, "ORD-05": 1, "ORD-06": 1, "ORD-07": 1, "ORD-08": 1, "ORD-09": 1,
        # Pillar 2 (23): zebpay_security.txt: VAPT(security testing)=1, BugBounty=1, Anomaly(monitoring)=1, DDoS=0(only in legal disclaimer),
        # PastComp=0, PoR/Audit=1(third-party reviews), BgCheck=1("thorough background verification"), InOffice=0, RBAC=1,
        # FundSeg=0, Omnibus=0(zebpay_legal.txt "commingled"), HotCold=1, PortionOffline=0("majority"), AirGap=0, Multisig=0, ColdEnc=0,
        # HSM=0, GeoDist=0, MPC=0, DelayTx=0, RemoteBackup=0, InsurLtd=0, InsurUnavail=0
        "ORD-10": 1, "ORD-11": 1, "ORD-12": 1, "ORD-13": 0, "ORD-14": 0, "ORD-15": 1, "ORD-16": 1, "ORD-17": 0, "ORD-18": 1,
        "ORD-19": 0, "ORD-20": 0, "ORD-21": 1, "ORD-22": 0, "ORD-23": 0, "ORD-24": 0, "ORD-25": 0, "ORD-26": 0, "ORD-27": 0,
        "ORD-28": 0, "ORD-29": 0, "ORD-30": 0, "ORD-31": 0, "ORD-32": 0,
        # Pillar 3 (11): zebpay_legal.txt explicitly puts cyber-security incidents & 3rd parties in Force Majeure (0) & disclaims liability (0)
        "ORD-33": 1, "ORD-34": 0, "ORD-35": 0, "ORD-36": 0, "ORD-37": 0, "ORD-38": 0, "ORD-39": 0, "ORD-40": 1, "ORD-41": 0, "ORD-42": 0, "ORD-43": 0,
        # Pillar 4 (42)
        "ORD-44": 1, "ORD-45": 1, "ORD-46": 1, "ORD-47": 1, "ORD-48": 1, "ORD-49": 1, "ORD-50": 1, "ORD-51": 1, "ORD-52": 1, "ORD-53": 1, "ORD-54": 0, "ORD-55": 0, "ORD-56": 1, "ORD-57": 1,
        "ORD-58": 1, "ORD-59": 1, "ORD-60": 1, "ORD-61": 1, "ORD-62": 1, "ORD-63": 1, "ORD-64": 1,
        "ORD-65": 1, "ORD-66": 0, "ORD-67": 0, "ORD-68": 1,
        "ORD-69": 1, "ORD-70": 1, "ORD-71": 1, "ORD-72": 1, "ORD-73": 1, "ORD-74": 0, "ORD-75": 0, "ORD-76": 1, "ORD-77": 1,
        "ORD-78": 0, "ORD-79": 1, "ORD-80": 0, "ORD-81": 0, "ORD-82": 0, "ORD-83": 0, "ORD-84": 0, "ORD-85": 0,
    },
    "Unocoin": {
        # Pillar 1 (9): Unocoin Tech Pvt Ltd=1, addr=1, contact=1, law=1, FIU=1, mult=0, ISO=0 (2026-12-06 baseline; live site 403 Cloudflare)
        "ORD-01": 1, "ORD-02": 1, "ORD-03": 1, "ORD-04": 1, "ORD-05": 1, "ORD-06": 1, "ORD-07": 1, "ORD-08": 0, "ORD-09": 0,
        # Pillar 2 (23): ORD-30 recoded 1->0 so Layer 1 reflects strictly ex-ante disclosures (post-hoc paper backup removed)
        "ORD-10": 0, "ORD-11": 0, "ORD-12": 0, "ORD-13": 0, "ORD-14": 0, "ORD-15": 1, "ORD-16": 0, "ORD-17": 0, "ORD-18": 0,
        "ORD-19": 0, "ORD-20": 0, "ORD-21": 1, "ORD-22": 1, "ORD-23": 0, "ORD-24": 1, "ORD-25": 1, "ORD-26": 0, "ORD-27": 1,
        "ORD-28": 1, "ORD-29": 0, "ORD-30": 0, "ORD-31": 0, "ORD-32": 0,
        # Pillar 3 (11)
        "ORD-33": 1, "ORD-34": 0, "ORD-35": 0, "ORD-36": 0, "ORD-37": 0, "ORD-38": 0, "ORD-39": 0, "ORD-40": 0, "ORD-41": 0, "ORD-42": 0, "ORD-43": 0,
        # Pillar 4 (42)
        "ORD-44": 1, "ORD-45": 1, "ORD-46": 1, "ORD-47": 1, "ORD-48": 1, "ORD-49": 1, "ORD-50": 1, "ORD-51": 0, "ORD-52": 1, "ORD-53": 1, "ORD-54": 0, "ORD-55": 0, "ORD-56": 1, "ORD-57": 1,
        "ORD-58": 1, "ORD-59": 1, "ORD-60": 1, "ORD-61": 1, "ORD-62": 1, "ORD-63": 1, "ORD-64": 1,
        "ORD-65": 0, "ORD-66": 0, "ORD-67": 0, "ORD-68": 0,
        "ORD-69": 1, "ORD-70": 1, "ORD-71": 1, "ORD-72": 1, "ORD-73": 0, "ORD-74": 0, "ORD-75": 0, "ORD-76": 1, "ORD-77": 1,
        "ORD-78": 0, "ORD-79": 0, "ORD-80": 0, "ORD-81": 0, "ORD-82": 0, "ORD-83": 0, "ORD-84": 0, "ORD-85": 0,
    },
    "CoinSwitch": {
        # Pillar 1 (9): Bitcipher Labs LLP (coinswitch_terms.txt & coinswitch_aml_policy.txt), ISO27001:2022=1
        "ORD-01": 1, "ORD-02": 1, "ORD-03": 1, "ORD-04": 1, "ORD-05": 1, "ORD-06": 1, "ORD-07": 1, "ORD-08": 0, "ORD-09": 1,
        # Pillar 2 (23): BugBase=1, Anomaly(continuous monitoring in aml_policy)=1, PoR=1, HotCold=1
        "ORD-10": 0, "ORD-11": 1, "ORD-12": 1, "ORD-13": 0, "ORD-14": 0, "ORD-15": 1, "ORD-16": 0, "ORD-17": 0, "ORD-18": 0,
        "ORD-19": 0, "ORD-20": 0, "ORD-21": 1, "ORD-22": 0, "ORD-23": 0, "ORD-24": 0, "ORD-25": 0, "ORD-26": 0, "ORD-27": 0,
        "ORD-28": 0, "ORD-29": 0, "ORD-30": 0, "ORD-31": 0, "ORD-32": 0,
        # Pillar 3 (11): coinswitch_terms.txt Sec 8.2 caps liability at INR 100(ORD-40=1); Sec 8.3 Force Majeure explicitly includes
        # software/smart-contract bugs & information security attacks on service providers(ORD-37=0)
        "ORD-33": 1, "ORD-34": 0, "ORD-35": 0, "ORD-36": 0, "ORD-37": 0, "ORD-38": 0, "ORD-39": 0, "ORD-40": 1, "ORD-41": 0, "ORD-42": 0, "ORD-43": 0,
        # Pillar 4 (42): coinswitch_privacy.txt & coinswitch_terms.txt contain no user breach notification commitment(ORD-79=0, ORD-81=0)
        "ORD-44": 1, "ORD-45": 1, "ORD-46": 1, "ORD-47": 1, "ORD-48": 1, "ORD-49": 1, "ORD-50": 1, "ORD-51": 1, "ORD-52": 1, "ORD-53": 1, "ORD-54": 0, "ORD-55": 0, "ORD-56": 1, "ORD-57": 1,
        "ORD-58": 1, "ORD-59": 1, "ORD-60": 1, "ORD-61": 1, "ORD-62": 1, "ORD-63": 1, "ORD-64": 1,
        "ORD-65": 0, "ORD-66": 0, "ORD-67": 0, "ORD-68": 1,
        "ORD-69": 1, "ORD-70": 1, "ORD-71": 1, "ORD-72": 1, "ORD-73": 1, "ORD-74": 0, "ORD-75": 0, "ORD-76": 1, "ORD-77": 1,
        "ORD-78": 0, "ORD-79": 0, "ORD-80": 0, "ORD-81": 0, "ORD-82": 0, "ORD-83": 0, "ORD-84": 0, "ORD-85": 0,
    },
    "Mudrex": {
        # Pillar 1 (9): RPFAS Tech Pvt Ltd + EU/LT entity, FIU(VA00031079)=1, ISO27001+SOC2Type2=1 (mudrex_security.txt)
        "ORD-01": 1, "ORD-02": 1, "ORD-03": 1, "ORD-04": 1, "ORD-05": 1, "ORD-06": 1, "ORD-07": 1, "ORD-08": 1, "ORD-09": 1,
        # Pillar 2 (23): mudrex_security.txt: 24/7 continuous monitoring(ORD-12=1), independent audits(ORD-15=1), secured custody(ORD-21=1);
        # VAPT(ORD-10=0), RBAC(ORD-18=0), ColdEnc(ORD-25=0) not stated in archived mudrex_security.txt/mudrex_terms.txt
        "ORD-10": 0, "ORD-11": 0, "ORD-12": 1, "ORD-13": 0, "ORD-14": 0, "ORD-15": 1, "ORD-16": 0, "ORD-17": 0, "ORD-18": 0,
        "ORD-19": 0, "ORD-20": 0, "ORD-21": 1, "ORD-22": 0, "ORD-23": 0, "ORD-24": 0, "ORD-25": 0, "ORD-26": 0, "ORD-27": 0,
        "ORD-28": 0, "ORD-29": 0, "ORD-30": 0, "ORD-31": 0, "ORD-32": 0,
        # Pillar 3 (11): mudrex_terms.txt Force Majeure is generic without explicit cyberattack clause (ORD-37=1)
        "ORD-33": 1, "ORD-34": 0, "ORD-35": 0, "ORD-36": 0, "ORD-37": 1, "ORD-38": 0, "ORD-39": 0, "ORD-40": 1, "ORD-41": 0, "ORD-42": 0, "ORD-43": 0,
        # Pillar 4 (42)
        "ORD-44": 1, "ORD-45": 1, "ORD-46": 1, "ORD-47": 1, "ORD-48": 1, "ORD-49": 1, "ORD-50": 1, "ORD-51": 1, "ORD-52": 1, "ORD-53": 1, "ORD-54": 0, "ORD-55": 0, "ORD-56": 1, "ORD-57": 1,
        "ORD-58": 1, "ORD-59": 1, "ORD-60": 1, "ORD-61": 1, "ORD-62": 1, "ORD-63": 1, "ORD-64": 1,
        "ORD-65": 0, "ORD-66": 0, "ORD-67": 0, "ORD-68": 1,
        "ORD-69": 1, "ORD-70": 1, "ORD-71": 1, "ORD-72": 1, "ORD-73": 1, "ORD-74": 0, "ORD-75": 0, "ORD-76": 1, "ORD-77": 1,
        "ORD-78": 0, "ORD-79": 0, "ORD-80": 0, "ORD-81": 0, "ORD-82": 0, "ORD-83": 0, "ORD-84": 0, "ORD-85": 0,
    },
    "Delta Exchange India": {
        # Pillar 1 (9): Excelium Tech Pvt Ltd (delta_terms.txt), Mumbai address=1, FIU(VA00041101)=1
        "ORD-01": 1, "ORD-02": 1, "ORD-03": 1, "ORD-04": 1, "ORD-05": 1, "ORD-06": 1, "ORD-07": 1, "ORD-08": 0, "ORD-09": 0,
        # Pillar 2 (23): delta_terms.txt explicitly states "multi-signature controls" (ORD-24=1) and "delayed withdrawals" (ORD-29=1),
        # plus books/records customer asset segregation (ORD-19=1) alongside omnibus/pooled wallets (ORD-20=0)
        "ORD-10": 0, "ORD-11": 1, "ORD-12": 1, "ORD-13": 0, "ORD-14": 0, "ORD-15": 0, "ORD-16": 0, "ORD-17": 0, "ORD-18": 0,
        "ORD-19": 1, "ORD-20": 0, "ORD-21": 0, "ORD-22": 0, "ORD-23": 0, "ORD-24": 1, "ORD-25": 0, "ORD-26": 0, "ORD-27": 0,
        "ORD-28": 0, "ORD-29": 1, "ORD-30": 0, "ORD-31": 0, "ORD-32": 0,
        # Pillar 3 (11): delta_terms.txt explicitly includes cyberattack/malware/DDoS/data breach under Force Majeure (0)
        "ORD-33": 1, "ORD-34": 0, "ORD-35": 0, "ORD-36": 0, "ORD-37": 0, "ORD-38": 0, "ORD-39": 0, "ORD-40": 1, "ORD-41": 0, "ORD-42": 0, "ORD-43": 0,
        # Pillar 4 (42): delta_privacy.txt Sec 13.2 explicitly commits to notifying users & regulators of personal data breaches
        "ORD-44": 1, "ORD-45": 1, "ORD-46": 1, "ORD-47": 1, "ORD-48": 1, "ORD-49": 1, "ORD-50": 1, "ORD-51": 1, "ORD-52": 1, "ORD-53": 1, "ORD-54": 0, "ORD-55": 0, "ORD-56": 1, "ORD-57": 1,
        "ORD-58": 1, "ORD-59": 1, "ORD-60": 1, "ORD-61": 1, "ORD-62": 1, "ORD-63": 1, "ORD-64": 1,
        "ORD-65": 0, "ORD-66": 0, "ORD-67": 0, "ORD-68": 1,
        "ORD-69": 1, "ORD-70": 1, "ORD-71": 1, "ORD-72": 1, "ORD-73": 1, "ORD-74": 0, "ORD-75": 0, "ORD-76": 1, "ORD-77": 1,
        "ORD-78": 1, "ORD-79": 0, "ORD-80": 0, "ORD-81": 0, "ORD-82": 0, "ORD-83": 1, "ORD-84": 0, "ORD-85": 0,
    },
}

# ---------------------------------------------------------------------------
# 3. LAYER 2 VERIFIED INCIDENT CORPUS (2024-2026)
# Cross-verified across >=2 independent sources, deduplicated.
# ---------------------------------------------------------------------------
INCIDENTS = [
    {
        "incident_id": "INC-01",
        "exchange": "WazirX",
        "date": "2024-07-18",
        "category": "Custody / Multisig Exploit",
        "loss_usd_est": 230000000,
        "disruption_hours": 11000,  # >15 months until Oct 2025 restart
        "primary_vector": "Interface manipulation & social engineering on Safe multisig via Liminal Custody (DPRK Lazarus attribution)",
        "secondary_enabling_factors": "Insufficient independent transaction verification; signer concentration; lack of real-time signing behavioral anomaly detection",
        "disclosure_behavior": "Invoked Force Majeure; froze all withdrawals; Singapore restructuring & Recovery Tokens (Jan 2026 Fireblocks MPC upgrade)",
        "sources_verified": "WazirX official post-mortem; The Hindu; Wikipedia / Blockworks / FBI-linked Lazarus reports",
        "pillar_impact": "Pillar 1 (-25), Pillar 2 (-60), Pillar 3 (-70), Pillar 4 (-15)",
        "p1_ded": 25, "p2_ded": 60, "p3_ded": 70, "p4_ded": 15,
    },
    {
        "incident_id": "INC-02",
        "exchange": "CoinDCX",
        "date": "2025-07-19",
        "category": "Operational Hot-Wallet Breach",
        "loss_usd_est": 44000000,
        "disruption_hours": 24,
        "primary_vector": "Employee laptop malware / endpoint compromise via targeted recruitment lure leading to internal liquidity wallet key theft",
        "secondary_enabling_factors": "Insufficient endpoint isolation and privileged key access controls; lack of immediate public alerting",
        "disclosure_behavior": "17-hour public disclosure delay until ZachXBT & Cyvers flagged outflows; absorbed $44M from corporate treasury",
        "sources_verified": "CoinDCX official blog/X statements; The Hindu; The Record; ZachXBT/Cyvers on-chain alerts",
        "pillar_impact": "Pillar 2 (-40), Pillar 4 (-25)",
        "p1_ded": 0, "p2_ded": 40, "p3_ded": 0, "p4_ded": 25,
    },
    {
        "incident_id": "INC-03",
        "exchange": "CoinDCX",
        "date": "2026-10-21",
        "category": "Retired-Wallet / Sweeping Failure",
        "loss_usd_est": 15990000,
        "disruption_hours": 24,
        "primary_vector": "Draining of 15.99M USDT (+ TRX) from deprecated TRON deposit addresses left over from July 2025 migration",
        "secondary_enabling_factors": "Automated wallet sweeping service failure; unmonitored legacy key lifecycle",
        "disclosure_behavior": "Initially dismissed on-chain alerts as 'false alarm'; later confirmed deprecated wallet flaw & absorbed loss",
        "sources_verified": "CoinDCX official post-incident clarification; TokenPost; Binance Square / Elets",
        "pillar_impact": "Pillar 2 (-20), Pillar 4 (-35)",
        "p1_ded": 0, "p2_ded": 20, "p3_ded": 0, "p4_ded": 35,
    },
    {
        "incident_id": "INC-04",
        "exchange": "CoinDCX",
        "date": "2026-10-29",
        "category": "Third-Party Liquidity Dependency Disruption",
        "loss_usd_est": 0,
        "disruption_hours": 48,
        "primary_vector": "Upstream liquidity dependency disruption following Binance operational/security incident",
        "secondary_enabling_factors": "Concentrated offshore counterparty liquidity reliance for Indian derivatives markets",
        "disclosure_behavior": "Forced futures trading into precautionary 'reduce-only' mode",
        "sources_verified": "FinanceFeeds; CoinDCX market advisory",
        "pillar_impact": "Pillar 2 (-10)",
        "p1_ded": 0, "p2_ded": 10, "p3_ded": 0, "p4_ded": 0,
    },
    {
        "incident_id": "INC-05",
        "exchange": "CoinDCX",
        "date": "2026-10-24",
        "category": "Third-Party SaaS Vendor Data Breach (Plotline)",
        "loss_usd_est": 0,
        "disruption_hours": 0,
        "primary_vector": "Unauthorized access to third-party in-app messaging vendor Plotline (Oct 24-26 & Oct 30-31, 2026)",
        "secondary_enabling_factors": "Third-party SaaS integration storing customer PII (names, emails, linked bank names)",
        "disclosure_behavior": "Vendor notified Oct 31; CoinDCX emailed users mid-Nov 2026 calling impact 'small number' without count",
        "sources_verified": "CryptoTimes; TokenPost; OneBullex; IAmLeaked",
        "pillar_impact": "Pillar 2 (-20), Pillar 4 (-25)",
        "p1_ded": 0, "p2_ded": 20, "p3_ded": 0, "p4_ded": 25,
    },
    {
        "incident_id": "INC-06",
        "exchange": "WazirX",
        "date": "2026-10-30",
        "category": "Third-Party SaaS Vendor Data Breach (MoEngage)",
        "loss_usd_est": 0,
        "disruption_hours": 0,
        "primary_vector": "Compromised third-party provider credentials accessing MoEngage cloud marketing infrastructure",
        "secondary_enabling_factors": "Third-party vendor data sync exposing emails, contact IDs, device metadata, engagement attributes",
        "disclosure_behavior": "User email alert Nov 21-23, 2026; exact Indian exchange user count undisclosed",
        "sources_verified": "Elets; UnfilterStory; Outlook Money",
        "pillar_impact": "Pillar 2 (-20), Pillar 4 (-25)",
        "p1_ded": 0, "p2_ded": 20, "p3_ded": 0, "p4_ded": 25,
    },
    {
        "incident_id": "INC-07",
        "exchange": "ZebPay",
        "date": "2026-10-30",
        "category": "Third-Party SaaS Vendor Data Breach (MoEngage)",
        "loss_usd_est": 0,
        "disruption_hours": 0,
        "primary_vector": "Compromised third-party provider credentials accessing MoEngage cloud marketing infrastructure",
        "secondary_enabling_factors": "Third-party vendor data sync exposing identifiers, contact details, device data, app settings, activity records",
        "disclosure_behavior": "User email alert Nov 21-23, 2026; exact impacted user count undisclosed",
        "sources_verified": "Elets; Analytics Insight; BigGo",
        "pillar_impact": "Pillar 2 (-20), Pillar 4 (-25)",
        "p1_ded": 0, "p2_ded": 20, "p3_ded": 0, "p4_ded": 25,
    },
    {
        "incident_id": "INC-08",
        "exchange": "Unocoin",
        "date": "2026-11-06",
        "category": "Hot-Wallet / Legacy Paper Backup Breach",
        "loss_usd_est": 200000,
        "disruption_hours": 168,  # Nov 9 suspension -> phased rebuild >7 days
        "primary_vector": "Server breach + compromise of 8-year-old physical paper backup key & user key in 2-of-3 BitGo multisig",
        "secondary_enabling_factors": "Unrotated 8-year legacy backup key bypassed BitGo/Fireblocks platform freezes; full server rebuild required",
        "disclosure_behavior": "Froze BitGo/Fireblocks Nov 6; suspended platform Nov 9; initial denial reversed 5 days later (Nov 12-13); absorbed ~$200K",
        "sources_verified": "Unocoin official updates; SC World; Bitcoin.com; KuCoin/The Defiant",
        "pillar_impact": "Pillar 2 (-25), Pillar 3 (-15), Pillar 4 (-50)",
        "p1_ded": 0, "p2_ded": 25, "p3_ded": 15, "p4_ded": 50,
    },
    {
        "incident_id": "INC-09",
        "exchange": "Mudrex",
        "date": "2026-10-28",
        "category": "ED FEMA Enforcement Search",
        "loss_usd_est": 0,
        "disruption_hours": 0,
        "primary_vector": "ED Section 37 FEMA searches at RPFAS Technologies / Saber.money & Instadapp over >Rs 5,000 Cr (~$538M) cross-border USDT/USDC flows",
        "secondary_enabling_factors": "Alleged overseas entity / offshore liquidity routing (Binance, Bybit) bypassing RBI FEMA channels",
        "disclosure_behavior": "Official ED press release; BWA SRB subsequently issued 60-day legal/product review advisory",
        "sources_verified": "Enforcement Directorate press release; The Indian Express; Economic Times",
        "pillar_impact": "Pillar 1 (-50)",
        "p1_ded": 50, "p2_ded": 0, "p3_ded": 0, "p4_ded": 0,
    },
    {
        "incident_id": "INC-10",
        "exchange": "CoinDCX",
        "date": "2026-11-12",
        "category": "ED FEMA Enforcement Search",
        "loss_usd_est": 0,
        "disruption_hours": 0,
        "primary_vector": "ED Bengaluru Zone Section 37 FEMA searches at Neblio Technologies (CoinDCX) probing derivatives, RWA tokens & offshore USDT routing",
        "secondary_enabling_factors": "Cross-border derivatives / liquidity mirroring with offshore exchanges without FEMA authorization",
        "disclosure_behavior": "ED press release; CoinDCX stated full cooperation & continued operations",
        "sources_verified": "Enforcement Directorate press release; The Defiant; TradeSteady",
        "pillar_impact": "Pillar 1 (-50)",
        "p1_ded": 50, "p2_ded": 0, "p3_ded": 0, "p4_ded": 0,
    },
    {
        "incident_id": "INC-11",
        "exchange": "Delta Exchange India",
        "date": "2026-11-12",
        "category": "ED FEMA Enforcement Search",
        "loss_usd_est": 0,
        "disruption_hours": 0,
        "primary_vector": "ED Bengaluru Zone Section 37 FEMA searches at Excelium Technologies (Delta Exchange India) probing F&O, tokenized equities & offshore routing",
        "secondary_enabling_factors": "Alleged INR-to-USDT mirroring & offshore liquidity entity structuring",
        "disclosure_behavior": "ED press release; Delta Exchange stated compliance cooperation",
        "sources_verified": "Enforcement Directorate press release; Elets; BitBase",
        "pillar_impact": "Pillar 1 (-50)",
        "p1_ded": 50, "p2_ded": 0, "p3_ded": 0, "p4_ded": 0,
    },
]

INCIDENT_TRACEABILITY = {
    "INC-01": {
        "affected_system_or_wallet_function": "Safe multisig signing interface and Liminal custody (as described in primary_vector)",
        "blockchain_network": "Not specified in incident ledger",
        "public_forensic_artifact": "No transaction hash, address, block reference, or explorer URL recorded – needs manual collection",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Official post-mortem and secondary reporting named; transaction-level artifact not listed",
    },
    "INC-02": {
        "affected_system_or_wallet_function": "Employee endpoint and internal liquidity hot-wallet key (as described in primary_vector)",
        "blockchain_network": "Not specified in incident ledger",
        "public_forensic_artifact": "On-chain alerts are named, but no transaction hash, address, block reference, or explorer URL is recorded – needs manual collection",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Official statements, secondary reporting, and on-chain alerts are named; source-level artifacts are not linked",
    },
    "INC-03": {
        "affected_system_or_wallet_function": "Deprecated TRON deposit addresses and automated wallet-sweeping service (as described in primary_vector and secondary_enabling_factors)",
        "blockchain_network": "TRON (named in primary_vector)",
        "public_forensic_artifact": "On-chain alerts are mentioned, but no transaction hash, address, block reference, or explorer URL is recorded – needs manual collection",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Official clarification and secondary reporting named; on-chain alerts mentioned but not linked",
    },
    "INC-04": {
        "affected_system_or_wallet_function": "Upstream liquidity dependency and CoinDCX futures trading (as described in primary_vector and disclosure_behavior)",
        "blockchain_network": "Not specified in incident ledger",
        "public_forensic_artifact": "No blockchain transaction artifact is listed; this is recorded as a liquidity/service disruption",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Market advisory and secondary reporting named; no chain-level artifact listed",
    },
    "INC-05": {
        "affected_system_or_wallet_function": "Plotline in-app messaging SaaS integration and customer PII (as described in primary_vector and secondary_enabling_factors)",
        "blockchain_network": "Not applicable to the described SaaS/data event; no blockchain network stated",
        "public_forensic_artifact": "No blockchain transaction artifact is listed; this is recorded as a vendor data event",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Vendor/user notices and secondary reporting named; no chain-level artifact listed",
    },
    "INC-06": {
        "affected_system_or_wallet_function": "MoEngage cloud marketing infrastructure, provider credentials, and vendor data sync (as described in primary_vector and secondary_enabling_factors)",
        "blockchain_network": "Not applicable to the described SaaS/data event; no blockchain network stated",
        "public_forensic_artifact": "No blockchain transaction artifact is listed; this is recorded as a vendor data event",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "User notice and secondary reporting named; no chain-level artifact listed",
    },
    "INC-07": {
        "affected_system_or_wallet_function": "MoEngage cloud marketing infrastructure, provider credentials, and vendor data sync (as described in primary_vector and secondary_enabling_factors)",
        "blockchain_network": "Not applicable to the described SaaS/data event; no blockchain network stated",
        "public_forensic_artifact": "No blockchain transaction artifact is listed; this is recorded as a vendor data event",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "User notice and secondary reporting named; no chain-level artifact listed",
    },
    "INC-08": {
        "affected_system_or_wallet_function": "Exchange server, legacy paper backup key, and 2-of-3 BitGo multisig (as described in primary_vector)",
        "blockchain_network": "Not specified in incident ledger",
        "public_forensic_artifact": "No transaction hash, address, block reference, or explorer URL recorded – needs manual collection",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Official updates and secondary reporting named; no chain-level artifact listed",
    },
    "INC-09": {
        "affected_system_or_wallet_function": "Regulatory search; no technical system compromise is specified in the incident ledger",
        "blockchain_network": "Not applicable to the described regulatory search; no chain failure stated",
        "public_forensic_artifact": "No blockchain forensic artifact is listed for this regulatory event",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Official regulatory release and secondary reporting named; this is not recorded as a cyber compromise",
    },
    "INC-10": {
        "affected_system_or_wallet_function": "Regulatory search; no technical system compromise is specified in the incident ledger",
        "blockchain_network": "Not applicable to the described regulatory search; no chain failure stated",
        "public_forensic_artifact": "No blockchain forensic artifact is listed for this regulatory event",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Official regulatory release and secondary reporting named; this is not recorded as a cyber compromise",
    },
    "INC-11": {
        "affected_system_or_wallet_function": "Regulatory search; no technical system compromise is specified in the incident ledger",
        "blockchain_network": "Not applicable to the described regulatory search; no chain failure stated",
        "public_forensic_artifact": "No blockchain forensic artifact is listed for this regulatory event",
        "source_urls": "Data not present – needs manual collection",
        "source_capture_date": "Data not present – needs manual collection",
        "evidence_modality": "Official regulatory release and secondary reporting named; this is not recorded as a cyber compromise",
    },
}

# ---------------------------------------------------------------------------
# 4. YAVAS & BROMME (2026) 25 BCMS CONTROLS + INDIAN INCIDENT MAPPING
# Exact control IDs, domains, and descriptions from arXiv:2605.18484v1 Table 2 & Sec 5.2
# Mapping across the 11 verified Indian incidents: "P" (Primary), "S" (Secondary), "-"
# ---------------------------------------------------------------------------
BCMS_25 = [
    ("BCMS-01", "Threat analysis & risk management", "Blockchain-specific threat analysis and risk management",
     {"INC-01": "P", "INC-02": "P", "INC-03": "P", "INC-04": "S", "INC-05": "S", "INC-06": "S", "INC-07": "S", "INC-08": "P", "INC-09": "S", "INC-10": "S", "INC-11": "S"}),
    ("BCMS-02", "Security mechanisms & network protection", "Security of consensus mechanisms",
     {"INC-01": "-", "INC-02": "-", "INC-03": "-", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "-", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-03", "Security mechanisms & network protection", "Protection of validators and network nodes",
     {"INC-01": "-", "INC-02": "-", "INC-03": "-", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "-", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-04", "Key & data management", "Cryptographic key management",
     {"INC-01": "S", "INC-02": "P", "INC-03": "P", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "P", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-05", "Monitoring & auditability", "Audit and monitoring systems for blockchain transactions",
     {"INC-01": "P", "INC-02": "P", "INC-03": "P", "INC-04": "S", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "P", "INC-09": "S", "INC-10": "S", "INC-11": "S"}),
    ("BCMS-06", "Emergency management & recovery", "Incident recovery planning for blockchain environments",
     {"INC-01": "P", "INC-02": "S", "INC-03": "S", "INC-04": "S", "INC-05": "S", "INC-06": "S", "INC-07": "S", "INC-08": "P", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-07", "Training & awareness", "Security awareness and training for blockchain environments",
     {"INC-01": "P", "INC-02": "P", "INC-03": "-", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "S", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-08", "Secure development & deployment", "Secure coding for smart contracts",
     {"INC-01": "S", "INC-02": "-", "INC-03": "-", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "-", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-09", "Key & data management", "Protection of user wallets",
     {"INC-01": "P", "INC-02": "S", "INC-03": "P", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "P", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-10", "General blockchain security assurance", "Security assessment of blockchain implementations",
     {"INC-01": "S", "INC-02": "S", "INC-03": "S", "INC-04": "-", "INC-05": "S", "INC-06": "S", "INC-07": "S", "INC-08": "S", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-11", "Key & data management", "Encryption of blockchain-related data",
     {"INC-01": "-", "INC-02": "S", "INC-03": "-", "INC-04": "-", "INC-05": "S", "INC-06": "S", "INC-07": "S", "INC-08": "S", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-12", "Monitoring & auditability", "Monitoring of smart contracts",
     {"INC-01": "S", "INC-02": "-", "INC-03": "S", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "-", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-13", "Key & data management", "Security policies for off-chain data",
     {"INC-01": "S", "INC-02": "P", "INC-03": "S", "INC-04": "-", "INC-05": "P", "INC-06": "P", "INC-07": "P", "INC-08": "P", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-14", "Security mechanisms & network protection", "Secure network protocols for blockchain communication",
     {"INC-01": "-", "INC-02": "S", "INC-03": "-", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "S", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-15", "Access control & incident response", "Incident response for blockchain-specific attacks",
     {"INC-01": "P", "INC-02": "P", "INC-03": "P", "INC-04": "S", "INC-05": "S", "INC-06": "S", "INC-07": "S", "INC-08": "P", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-16", "Access control & incident response", "Access controls for blockchain administrators",
     {"INC-01": "P", "INC-02": "P", "INC-03": "S", "INC-04": "-", "INC-05": "S", "INC-06": "S", "INC-07": "S", "INC-08": "P", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-17", "Software & system updates", "Regular updates of blockchain software components",
     {"INC-01": "S", "INC-02": "S", "INC-03": "S", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "S", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-18", "Innovative technologies & safeguards", "Use of zero-knowledge proofs for data protection",
     {"INC-01": "-", "INC-02": "-", "INC-03": "-", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "-", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-19", "Innovative technologies & safeguards", "Secure design of blockchain architectures",
     {"INC-01": "P", "INC-02": "S", "INC-03": "P", "INC-04": "S", "INC-05": "S", "INC-06": "S", "INC-07": "S", "INC-08": "P", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-20", "Software & system updates", "Validation and verification of blockchain updates",
     {"INC-01": "P", "INC-02": "-", "INC-03": "S", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "-", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-21", "Governance & compliance", "Security of third-party service integration",
     {"INC-01": "P", "INC-02": "-", "INC-03": "-", "INC-04": "P", "INC-05": "P", "INC-06": "P", "INC-07": "P", "INC-08": "S", "INC-09": "S", "INC-10": "S", "INC-11": "S"}),
    ("BCMS-22", "Governance & compliance", "Blockchain governance and compliance",
     {"INC-01": "P", "INC-02": "S", "INC-03": "S", "INC-04": "P", "INC-05": "S", "INC-06": "S", "INC-07": "S", "INC-08": "S", "INC-09": "P", "INC-10": "P", "INC-11": "P"}),
    ("BCMS-23", "Security mechanisms & network protection", "Protection against 51% attacks",
     {"INC-01": "-", "INC-02": "-", "INC-03": "-", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "-", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-24", "Secure development & deployment", "Security assessments of smart contracts prior to deployment",
     {"INC-01": "-", "INC-02": "-", "INC-03": "-", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "-", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
    ("BCMS-25", "Emergency management & recovery", "Secure storage of blockchain backups",
     {"INC-01": "-", "INC-02": "-", "INC-03": "S", "INC-04": "-", "INC-05": "-", "INC-06": "-", "INC-07": "-", "INC-08": "P", "INC-09": "-", "INC-10": "-", "INC-11": "-"}),
]


SOURCE_MANIFEST = [
    ("CoinDCX", "Terms of Use", "data/layer1_docs/coindcx_terms.txt; data/layer1_docs/pdfs/coindcx_terms.pdf", "https://coindcx.s3.amazonaws.com/static/documents/terms-of-use.pdf", "2026-12-20 (re-captured S3 PDF)", "Complete PDF & text"),
    ("CoinDCX", "Privacy Policy & Compendium", "data/layer1_docs/coindcx_privacy.txt; data/layer1_docs/pdfs/coindcx_privacy.pdf", "https://coindcx.s3.amazonaws.com/static/documents/privacy-policy.pdf", "2026-12-20 (re-captured S3 PDF)", "Complete PDF & text"),
    ("CoinDCX", "Risk Disclosure", "data/layer1_docs/coindcx_risk_disclosure.txt; data/layer1_docs/pdfs/coindcx_risk_disclosure.pdf", "https://coindcx.s3.amazonaws.com/static/documents/risk-disclosure.pdf", "2026-12-20 (captured S3 PDF)", "Complete PDF & text"),
    ("CoinDCX", "Security Page", "data/layer1_docs/coindcx_security.txt", "https://coindcx.com/security/", "2026-12-06", "Complete text"),
    ("WazirX", "User Agreement / Terms of Use", "data/layer1_docs/wazirx_terms.txt; data/layer1_docs/pdfs/wazirx_terms.pdf", "https://s3.ap-south-1.amazonaws.com/wrx-assets/WazirXUserAgreement.pdf?v1", "2026-12-20 (re-captured S3 PDF)", "Complete PDF & text (47 pages)"),
    ("WazirX", "Privacy Policy v2.0", "data/layer1_docs/wazirx_privacy.txt; data/layer1_docs/pdfs/wazirx_privacy.pdf", "https://s3.ap-south-1.amazonaws.com/wrx-assets/privacy-policy/privacy-policy-v2.pdf", "2026-12-20 (captured S3 PDF)", "Complete PDF & text (14 pages)"),
    ("WazirX", "Security Page (Guardians of Trust)", "data/layer1_docs/wazirx_security.txt", "https://wazirx.com/guardians-of-trust", "2026-12-20", "Complete rendered text"),
    ("WazirX", "Bug Bounty Support Article", "data/layer1_docs/wazirx_bug_bounty.txt", "https://support.wazirx.com/hc/en-us/articles/360002288734-Do-you-have-a-Bug-Bounty-program", "2026-12-20", "Complete rendered text"),
    ("ZebPay", "Legal & Privacy Policy", "data/layer1_docs/zebpay_legal.txt", "https://zebpay.com/legal-privacy", "2026-12-06", "Complete text"),
    ("ZebPay", "Security Page", "data/layer1_docs/zebpay_security.txt", "https://zebpay.com/in/features/security", "2026-12-06", "Complete text"),
    ("Unocoin", "Live Website Capture", "(none archived locally)", "https://www.unocoin.com/", "2026-12-06 baseline (re-check blocked 2026-12-20)", "unverifiable – Cloudflare blocked (HTTP 403 anti-bot challenge; baseline ex-ante coding retained; ORD-30 set to 0)"),
    ("CoinSwitch", "Terms of Use", "data/layer1_docs/coinswitch_terms.txt", "https://coinswitch.co/terms-of-use", "2026-12-20 (rendered SPA)", "Complete rendered text"),
    ("CoinSwitch", "Privacy Policy", "data/layer1_docs/coinswitch_privacy.txt", "https://coinswitch.co/bc/privacy-policy", "2026-12-06", "Complete text"),
    ("CoinSwitch", "KYC-AML Policy", "data/layer1_docs/coinswitch_aml_policy.txt", "https://coinswitch.co/aml-policy", "2026-12-20 (rendered SPA)", "Complete rendered text"),
    ("CoinSwitch", "Trading Policy", "data/layer1_docs/coinswitch_trading_policy.txt", "https://coinswitch.co/trading-policy", "2026-12-20 (rendered SPA)", "Complete rendered text"),
    ("CoinSwitch", "Security Page", "data/layer1_docs/coinswitch_security.txt", "https://coinswitch.co/security", "2026-12-06", "HTTP 404 (no dedicated security page)"),
    ("CoinSwitch", "Bug Bounty / Vulnerability Disclosure", "data/layer1_docs/coinswitch_bug_bounty.txt", "https://coinswitch.co/bug-bounty", "2026-12-27", "Complete text (official bug bounty / security disclosure)"),
    ("Mudrex", "Terms & Conditions", "data/layer1_docs/mudrex_terms.txt", "https://mudrex.com/terms", "2026-12-06", "Complete text"),
    ("Mudrex", "Security Page", "data/layer1_docs/mudrex_security.txt", "https://mudrex.com/security", "2026-12-20", "Complete text"),
    ("Delta Exchange India", "Terms of Use", "data/layer1_docs/delta_terms.txt", "https://www.delta.exchange/terms-of-use", "2026-12-06", "Complete text"),
    ("Delta Exchange India", "Privacy Policy", "data/layer1_docs/delta_privacy.txt", "https://www.delta.exchange/privacy-policy", "2026-12-06", "Complete text"),
]

# Stratified 20-criterion sample across all 4 pillars for independent second-coder reliability
INTER_RATER_SAMPLE_20 = [
    "ORD-01", "ORD-07", "ORD-08", "ORD-09",                                  # P1 (4)
    "ORD-10", "ORD-11", "ORD-15", "ORD-19", "ORD-20", "ORD-21", "ORD-28", "ORD-31",  # P2 (8)
    "ORD-35", "ORD-37", "ORD-40", "ORD-41",                                  # P3 (4)
    "ORD-51", "ORD-61", "ORD-78", "ORD-83",                                  # P4 (4)
]


def symbol_for(req_type: str, score: int) -> str:
    """Return the benchmark display symbol for one binary criterion score."""
    if req_type == "Statutory_53":
        return "✓" if score == 1 else "✗"
    return "(✓)" if score == 1 else "(✗)"


def build_csvs() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Build the research source CSVs from the definitions in this module."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    DELIV_DIR.mkdir(parents=True, exist_ok=True)
    df_crit = pd.DataFrame(CRITERIA_85, columns=[
        "criterion_id", "pillar", "sub_category", "criterion_name",
        "mica_dora_ref", "requirement_type", "polarity", "indian_regulatory_mapping"
    ])
    df_crit.to_csv(DATA_DIR / "ordekian_85_criteria.csv", index=False, encoding="utf-8-sig")

    rows = []
    for _, c in df_crit.iterrows():
        cid = c["criterion_id"]
        row = {
            "criterion_id": cid,
            "pillar": c["pillar"],
            "sub_category": c["sub_category"],
            "criterion_name": c["criterion_name"],
            "requirement_type": c["requirement_type"],
            "polarity": c["polarity"],
        }
        for ex in EXCHANGES:
            val = CODING_MATRIX[ex][cid]
            row[ex] = val
            row[f"{ex}_symbol"] = symbol_for(c["requirement_type"], val)
        row["Unocoin_archive_status"] = "unverifiable – Cloudflare blocked"
        rows.append(row)
    df_l1 = pd.DataFrame(rows)
    df_l1.to_csv(DATA_DIR / "layer1_exchange_scores.csv", index=False, encoding="utf-8-sig")

    traceability_rows = [INCIDENT_TRACEABILITY[incident["incident_id"]] for incident in INCIDENTS]
    df_l2 = pd.concat([pd.DataFrame(INCIDENTS), pd.DataFrame(traceability_rows)], axis=1)
    df_l2.to_csv(DATA_DIR / "layer2_incidents_2024_2026.csv", index=False, encoding="utf-8-sig")

    bcms_rows = []
    for ctrl_id, domain, desc, mapping in BCMS_25:
        r = {"bcms_id": ctrl_id, "domain": domain, "description": desc}
        p_cnt = sum(1 for v in mapping.values() if v == "P")
        s_cnt = sum(1 for v in mapping.values() if v == "S")
        r["primary_count"] = p_cnt
        r["secondary_count"] = s_cnt
        r["total_implicated"] = p_cnt + s_cnt
        for inc_id in [inc["incident_id"] for inc in INCIDENTS]:
            r[inc_id] = mapping[inc_id]
        bcms_rows.append(r)
    df_bcms = pd.DataFrame(bcms_rows)
    df_bcms.to_csv(DATA_DIR / "bcms_25_controls_mapping.csv", index=False, encoding="utf-8-sig")

    df_manifest = pd.DataFrame(SOURCE_MANIFEST, columns=[
        "exchange", "document_type", "archived_path", "source_url", "capture_date", "status"
    ])
    df_manifest.to_csv(DATA_DIR / "layer1_source_manifest.csv", index=False, encoding="utf-8-sig")

    return df_crit, df_l1, df_l2, df_bcms, df_manifest


def build_workbook(
    df_crit: pd.DataFrame,
    df_l1: pd.DataFrame,
    df_l2: pd.DataFrame,
    df_bcms: pd.DataFrame,
    df_manifest: pd.DataFrame,
) -> Path:
    """Build and save the formula-linked research coding workbook."""
    wb = Workbook()
    header_fill = PatternFill("solid", fgColor="1F3864")
    header_font = Font(bold=True, color="FFFFFF", size=10)
    sub_fill = PatternFill("solid", fgColor="D9E1F2")
    pass_fill = PatternFill("solid", fgColor="E2EFDA")
    fail_fill = PatternFill("solid", fgColor="FCE4D6")
    thin = Side(border_style="thin", color="BFBFBF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    def style_sheet(
        ws: Worksheet, col_widths: dict[int, int] | None = None
    ) -> None:
        ws.freeze_panes = "A2"
        for cell in ws[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = border
        ws.row_dimensions[1].height = 28
        for row in ws.iter_rows(min_row=2):
            for cell in row:
                cell.border = border
                cell.alignment = Alignment(vertical="top", wrap_text=True)
        if col_widths:
            for idx, w in col_widths.items():
                ws.column_dimensions[get_column_letter(idx)].width = w

    # Sheet 1: 85_MiCA_DORA_India_Map
    ws1 = wb.active
    ws1.title = "85_MiCA_DORA_India_Map"
    ws1.append(list(df_crit.columns))
    for r in df_crit.itertuples(index=False):
        ws1.append(list(r))
    style_sheet(ws1, {1: 12, 2: 28, 3: 24, 4: 38, 5: 28, 6: 14, 7: 12, 8: 52})

    # Sheet 2: Layer1_Exchange_Coding (with numeric columns + formula summary at bottom)
    ws2 = wb.create_sheet("Layer1_Exchange_Coding")
    cols2 = ["criterion_id", "pillar", "criterion_name", "requirement_type", "polarity"] + EXCHANGES + [f"{e} (Sym)" for e in EXCHANGES]
    ws2.append(cols2)
    for _, row in df_l1.iterrows():
        ws2.append([row["criterion_id"], row["pillar"], row["criterion_name"], row["requirement_type"], row["polarity"]]
                   + [int(row[e]) for e in EXCHANGES]
                   + [row[f"{e}_symbol"] for e in EXCHANGES])
    # Add Excel formulas at rows 87-92
    ws2.append(["TOTAL", "All 4 Pillars", "Total Aligned Criteria (out of 85)", "", ""]
               + [f"=SUM({get_column_letter(6+i)}2:{get_column_letter(6+i)}86)" for i in range(len(EXCHANGES))]
               + ["" for _ in EXCHANGES])
    ws2.append(["S_comp (%)", "All 4 Pillars", "Procedural Compliance Score (0-100)", "", ""]
               + [f"=ROUND(100*{get_column_letter(6+i)}87/85,2)" for i in range(len(EXCHANGES))]
               + ["" for _ in EXCHANGES])
    ws2.append(["P1 (%)", "Institutional Legitimacy", "Pillar 1 Score (0-100, n=9)", "", ""]
               + [f"=ROUND(100*SUM({get_column_letter(6+i)}2:{get_column_letter(6+i)}10)/9,2)" for i in range(len(EXCHANGES))]
               + ["" for _ in EXCHANGES])
    ws2.append(["P2 (%)", "Operational Risk Management", "Pillar 2 Score (0-100, n=23)", "", ""]
               + [f"=ROUND(100*SUM({get_column_letter(6+i)}11:{get_column_letter(6+i)}33)/23,2)" for i in range(len(EXCHANGES))]
               + ["" for _ in EXCHANGES])
    ws2.append(["P3 (%)", "Exchange Liability", "Pillar 3 Score (0-100, n=11)", "", ""]
               + [f"=ROUND(100*SUM({get_column_letter(6+i)}34:{get_column_letter(6+i)}44)/11,2)" for i in range(len(EXCHANGES))]
               + ["" for _ in EXCHANGES])
    ws2.append(["P4 (%)", "Incident Management & Disclosure", "Pillar 4 Score (0-100, n=42)", "", ""]
               + [f"=ROUND(100*SUM({get_column_letter(6+i)}45:{get_column_letter(6+i)}86)/42,2)" for i in range(len(EXCHANGES))]
               + ["" for _ in EXCHANGES])
    style_sheet(ws2, {1: 12, 2: 26, 3: 38, 4: 14, 5: 10, **{6+i: 14 for i in range(14)}})
    for r_idx in range(2, 87):
        for c_idx in range(6, 13):
            cell = ws2.cell(row=r_idx, column=c_idx)
            cell.fill = pass_fill if cell.value == 1 else fail_fill
            cell.alignment = Alignment(horizontal="center")
    for r_idx in range(87, 93):
        for c_idx in range(1, 13):
            ws2.cell(row=r_idx, column=c_idx).fill = sub_fill
            ws2.cell(row=r_idx, column=c_idx).font = Font(bold=True)

    # Sheet 3: Layer2_Incidents_2024_2026
    ws3 = wb.create_sheet("Layer2_Incidents_2024_2026")
    ws3.append(list(df_l2.columns))
    for r in df_l2.itertuples(index=False):
        ws3.append(list(r))
    style_sheet(ws3, {1: 11, 2: 20, 3: 12, 4: 30, 5: 14, 6: 14, 7: 44, 8: 44, 9: 44, 10: 36, 11: 30})

    # Sheet 4: BCMS_25_Controls_Mapping
    ws4 = wb.create_sheet("BCMS_25_Controls_Mapping")
    ws4.append(list(df_bcms.columns))
    for r in df_bcms.itertuples(index=False):
        ws4.append(list(r))
    style_sheet(ws4, {1: 10, 2: 28, 3: 42, 4: 12, 5: 14, 6: 14, **{7+i: 9 for i in range(len(INCIDENTS))}})

    # Sheet 5: Compliance_Grounding_Summary (linked via Excel formulas!)
    ws5 = wb.create_sheet("Compliance_Grounding_Summary")
    ws5.append([
        "Exchange",
        "S_comp (0-100)",
        "S_comp P1 (%)", "S_comp P2 (%)", "S_comp P3 (%)", "S_comp P4 (%)",
        "S_resil P1 (%)", "S_resil P2 (%)", "S_resil P3 (%)", "S_resil P4 (%)",
        "S_resil (0-100)",
        "Scalar Gap |S_comp - S_resil| (0-1)",
        "4-Pillar L2 Delta_CG (0-1)",
    ])
    for idx, ex in enumerate(EXCHANGES):
        r_num = idx + 2
        col_let = get_column_letter(6 + idx)
        # Dynamic Excel formulas referencing Layer1_Exchange_Coding and Layer2_Incidents_2024_2026!
        s_comp = f"=Layer1_Exchange_Coding!{col_let}88"
        c_p1 = f"=Layer1_Exchange_Coding!{col_let}89"
        c_p2 = f"=Layer1_Exchange_Coding!{col_let}90"
        c_p3 = f"=Layer1_Exchange_Coding!{col_let}91"
        c_p4 = f"=Layer1_Exchange_Coding!{col_let}92"
        r_p1 = f"=MAX(0,100-SUMIF(Layer2_Incidents_2024_2026!$B$2:$B$12,A{r_num},Layer2_Incidents_2024_2026!$L$2:$L$12))"
        r_p2 = f"=MAX(0,100-SUMIF(Layer2_Incidents_2024_2026!$B$2:$B$12,A{r_num},Layer2_Incidents_2024_2026!$M$2:$M$12))"
        r_p3 = f"=MAX(0,100-SUMIF(Layer2_Incidents_2024_2026!$B$2:$B$12,A{r_num},Layer2_Incidents_2024_2026!$N$2:$N$12))"
        r_p4 = f"=MAX(0,100-SUMIF(Layer2_Incidents_2024_2026!$B$2:$B$12,A{r_num},Layer2_Incidents_2024_2026!$O$2:$O$12))"
        s_resil = f"=ROUND(AVERAGE(G{r_num}:J{r_num}),2)"
        scalar_gap = f"=ROUND(ABS(B{r_num}-K{r_num})/100,4)"
        l2_gap = f"=ROUND(SQRT(((C{r_num}-G{r_num})^2+(D{r_num}-H{r_num})^2+(E{r_num}-I{r_num})^2+(F{r_num}-J{r_num})^2)/4)/100,4)"
        ws5.append([ex, s_comp, c_p1, c_p2, c_p3, c_p4, r_p1, r_p2, r_p3, r_p4, s_resil, scalar_gap, l2_gap])
    style_sheet(ws5, {i: 18 for i in range(1, 14)})

    # Sheet 6: Layer1_Source_Provenance
    ws6 = wb.create_sheet("Layer1_Source_Provenance")
    ws6.append(["exchange", "document_type", "archived_path", "source_url", "capture_date", "status", "coder_attribution"])
    for r in df_manifest.itertuples(index=False):
        ws6.append(list(r) + ["Single Coder (Deepesh Batra; 2026-12-06 baseline, 2026-12-20 re-verified)"])
    style_sheet(ws6, {1: 20, 2: 26, 3: 46, 4: 58, 5: 28, 6: 36, 7: 44})

    # Sheet 7: InterRater_20_Sample (stratified 20-criterion template for independent second coder)
    ws7 = wb.create_sheet("InterRater_20_Sample")
    ws7.append(["criterion_id", "pillar", "criterion_name", "polarity"] + [f"{e}_Coder1" for e in EXCHANGES] + [f"{e}_Coder2" for e in EXCHANGES] + ["Agreement_Count_of_7"])
    sub_l1 = df_l1[df_l1["criterion_id"].isin(INTER_RATER_SAMPLE_20)].copy()
    for r_idx, (_, row) in enumerate(sub_l1.iterrows(), start=2):
        c1_vals = [int(row[e]) for e in EXCHANGES]
        c2_blanks = ["" for _ in EXCHANGES]
        agree_terms = [f"IF({get_column_letter(5+i)}{r_idx}={get_column_letter(12+i)}{r_idx},1,0)" for i in range(len(EXCHANGES))]
        agree_formula = f"=IF(COUNTA(L{r_idx}:R{r_idx})=7,SUM({','.join(agree_terms)}),\"\")"
        ws7.append([row["criterion_id"], row["pillar"], row["criterion_name"], row["polarity"]] + c1_vals + c2_blanks + [agree_formula])
    style_sheet(ws7, {1: 12, 2: 26, 3: 36, 4: 10, **{5+i: 13 for i in range(14)}, 19: 20})

    out_xlsx = DELIV_DIR / "India_Crypto_Compliance_Audit_Workbook.xlsx"
    wb.save(out_xlsx)
    logger.info("Saved workbook to %s", out_xlsx)
    return out_xlsx


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    df_crit, df_l1, df_l2, df_bcms, df_manifest = build_csvs()
    build_workbook(df_crit, df_l1, df_l2, df_bcms, df_manifest)
    logger.info("CSV files generated successfully in %s", DATA_DIR)
