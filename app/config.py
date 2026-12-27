"""Configuration constants, paths, domain mappings, and cryptographic sunset rules."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DELIVERABLES_DIR = BASE_DIR / "deliverables"
FRONTEND_DIR = BASE_DIR / "frontend"
DB_PATH = BASE_DIR / "cryptoguard.db"
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DB_PATH.as_posix()}")
APP_ENV = os.getenv("APP_ENV", "development").casefold()
CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:8000,http://127.0.0.1:8000",
    ).split(",")
    if origin.strip()
]

EXCHANGE_META = [
    {
        "slug": "coindcx",
        "name": "CoinDCX",
        "legal_entity": "Neblio Technologies Pvt. Ltd.",
        "domain": "coindcx.com",
        "api_host": "api.coindcx.com",
        "fiu_ind_registered": True,
        "bwa_srb_member": True,
        "claims_force_majeure": True,
    },
    {
        "slug": "wazirx",
        "name": "WazirX",
        "legal_entity": "Zanmai Labs Pvt. Ltd. / Zettai Pte. Ltd.",
        "domain": "wazirx.com",
        "api_host": "api.wazirx.com",
        "fiu_ind_registered": True,
        "bwa_srb_member": True,
        "claims_force_majeure": True,
    },
    {
        "slug": "zebpay",
        "name": "ZebPay",
        "legal_entity": "Awlencan Innovations India Ltd.",
        "domain": "zebpay.com",
        "api_host": "www.zebpay.com",
        "fiu_ind_registered": True,
        "bwa_srb_member": True,
        "claims_force_majeure": True,
    },
    {
        "slug": "unocoin",
        "name": "Unocoin",
        "legal_entity": "Unocoin Technologies Pvt. Ltd.",
        "domain": "unocoin.com",
        "api_host": "api.unocoin.com",
        "fiu_ind_registered": True,
        "bwa_srb_member": False,
        "claims_force_majeure": True,
    },
    {
        "slug": "coinswitch",
        "name": "CoinSwitch",
        "legal_entity": "Bitcipher Labs LLP",
        "domain": "coinswitch.co",
        "api_host": "api-trading.coinswitch.co",
        "fiu_ind_registered": True,
        "bwa_srb_member": True,
        "claims_force_majeure": True,
    },
    {
        "slug": "mudrex",
        "name": "Mudrex",
        "legal_entity": "RPFAS Technologies Pvt. Ltd.",
        "domain": "mudrex.com",
        "api_host": "mudrex.com",
        "fiu_ind_registered": True,
        "bwa_srb_member": True,
        "claims_force_majeure": False,
    },
    {
        "slug": "delta-exchange-india",
        "name": "Delta Exchange India",
        "legal_entity": "Excelium Technologies Pvt. Ltd.",
        "domain": "delta.exchange",
        "api_host": "api.india.delta.exchange",
        "fiu_ind_registered": True,
        "bwa_srb_member": False,
        "claims_force_majeure": True,
    },
]

PILLARS = [
    "Institutional Legitimacy",
    "Operational Risk Management",
    "Exchange Liability",
    "Incident Management & Disclosure",
]

# Algorithmic Sunset & Post-Quantum Readiness Policy (NIST IR 8547 / CNSA 2.0 / DORA)
SUNSET_RULES = {
    "tls_deprecated_versions": {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1", "TLSv1.2"},
    "tls_preferred": "TLSv1.3",
    "classical_quantum_vulnerable_algos": {"RSA", "ECDSA", "DSA", "DH", "ECDHE"},
    "rsa_sunset_year": 2030,
    "ecdsa_sunset_year": 2030,
    "pqc_hybrid_indicators": ("ML-KEM", "MLKEM", "KYBER", "X25519MLKEM768", "ML-DSA", "DILITHIUM"),
    "max_backup_key_age_days": 180,
    "min_cold_storage_pct": 90.0,
}

# Controls triggering Loss Attributability Override when Force Majeure is claimed
SAFE_HARBOR_REVOKING_BCMS = {"BCMS-04", "BCMS-05", "BCMS-16"}
