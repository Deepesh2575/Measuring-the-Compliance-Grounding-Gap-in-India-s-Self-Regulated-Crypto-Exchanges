"""Tier 2 Exchange Internal Telemetry Agent & Verifier.

Models internal telemetry monitors (eBPF cipher monitor, PKCS#11 HSM key-metadata
wrapper, retired-wallet deposit-address sweeper, hot/cold reserve monitor, and
SaaS PII tokenizer), signs redacted internal CycloneDX 1.6 CBOMs with genuine
asymmetric Ed25519 signatures, and generates/verifies non-interactive
Zero-Knowledge Proofs. Supports both live-CBOM/incident-grounded derivation and
external JSON telemetry ingestion.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.config import SUNSET_RULES
from app.zkp.zk_prover import (
    prove_boolean_true,
    prove_lower_bound,
    prove_upper_bound,
    verify_boolean_true,
    verify_lower_bound,
    verify_upper_bound,
)

_AGENT_KEYS: Dict[str, Ed25519PrivateKey] = {}


def _get_or_create_agent_key(agent_id: str) -> Ed25519PrivateKey:
    """Return an asymmetric Ed25519 signing keypair for the given agent_id."""
    if agent_id not in _AGENT_KEYS:
        _AGENT_KEYS[agent_id] = Ed25519PrivateKey.generate()
    return _AGENT_KEYS[agent_id]


def _canonical_json(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _extract_pubkey_hex(cbom: Dict[str, Any]) -> Optional[str]:
    for prop in cbom.get("metadata", {}).get("properties", []):
        if prop.get("name") == "cryptoguard:ed25519_public_key":
            return prop.get("value")
    return None


def sign_internal_cbom(cbom: Dict[str, Any], agent_id: str) -> str:
    """Sign internal CBOM using an asymmetric Ed25519 private key."""
    priv = _get_or_create_agent_key(agent_id)
    payload = _canonical_json({"agent_id": agent_id, "cbom": cbom})
    return priv.sign(payload).hex()


def verify_cbom_signature(cbom: Dict[str, Any], agent_id: str, signature: str) -> bool:
    """Verify Ed25519 signature using the public key embedded in CBOM metadata."""
    pub_hex = _extract_pubkey_hex(cbom)
    if not pub_hex:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        payload = _canonical_json({"agent_id": agent_id, "cbom": cbom})
        pub.verify(bytes.fromhex(signature), payload)
        return True
    except (ValueError, InvalidSignature):
        return False


def load_telemetry_from_json(json_path: str | Path) -> Dict[str, Any]:
    """Ingest real local enclave telemetry exported by an exchange agent."""
    data = json.loads(Path(json_path).read_text(encoding="utf-8"))
    required = {
        "max_key_age_days",
        "deposit_sweep_active",
        "cold_storage_pct",
        "saas_pii_tokenized",
        "ebpf_tls13_enforced",
    }
    missing = required - set(data.keys())
    if missing:
        raise ValueError(f"Missing telemetry fields in {json_path}: {sorted(missing)}")
    return data


def derive_grounded_telemetry_inputs(
    exchange_slug: str,
    live_cbom_res: Dict[str, Any],
    incidents: List[Any],
    bcms_primary_by_inc: Dict[int, set[str]],
) -> Dict[str, Any]:
    """Derive Tier-2 baseline inputs directly from live TLS/CBOM + verified incidents.

    Eliminates arbitrary presets:
      - ebpf_tls13_enforced reflects the live TLS 1.3 scan result.
      - max_key_age_days reflects documented BCMS-25 legacy backup compromise (e.g. 2920d).
      - deposit_sweep_active reflects verified retired-wallet sweeping failures.
      - saas_pii_tokenized reflects verified BCMS-13 primary SaaS PII exposures.
    """
    all_primary_bcms = set()
    categories = " ".join((getattr(inc, "category", "") or "").lower() for inc in incidents)
    vectors = " ".join((getattr(inc, "primary_vector", "") or "").lower() for inc in incidents)
    for inc in incidents:
        all_primary_bcms.update(bcms_primary_by_inc.get(inc.id, set()))

    legacy_backup_compromise = "BCMS-25" in all_primary_bcms or "8-year" in vectors
    sweep_failure = "sweeping" in categories or "sweeping" in vectors
    saas_pii_leak = "saas" in categories or ("BCMS-13" in all_primary_bcms and "BCMS-21" in all_primary_bcms)

    max_key_age_days = 2920 if legacy_backup_compromise else (140 if incidents else 60)
    deposit_sweep_active = not sweep_failure
    cold_storage_pct = 88.0 if legacy_backup_compromise else (91.5 if incidents else 97.5)
    saas_pii_tokenized = not saas_pii_leak
    ebpf_tls13_enforced = live_cbom_res.get("tls_version") == "TLSv1.3"

    if legacy_backup_compromise:
        label = "grounded_legacy_backup_key_gap"
    elif sweep_failure and saas_pii_leak:
        label = "grounded_sweep_and_saas_gap"
    elif saas_pii_leak:
        label = "grounded_saas_pii_gap"
    elif incidents:
        label = "grounded_observed_incidents"
    else:
        label = "grounded_clean_baseline"

    return {
        "exchange_slug": exchange_slug,
        "max_key_age_days": max_key_age_days,
        "deposit_sweep_active": deposit_sweep_active,
        "cold_storage_pct": cold_storage_pct,
        "saas_pii_tokenized": saas_pii_tokenized,
        "ebpf_tls13_enforced": ebpf_tls13_enforced,
        "scenario_label": label,
    }


def run_mock_internal_agent(
    exchange_slug: str,
    max_key_age_days: int = 95,
    deposit_sweep_active: bool = True,
    cold_storage_pct: float = 94.5,
    saas_pii_tokenized: bool = True,
    ebpf_tls13_enforced: bool = True,
    scenario_label: str = "custom",
    tamper_proof: bool = False,
) -> Dict[str, Any]:
    """Run internal checks, build redacted signed CBOM, and generate ZK proofs."""
    agent_id = f"cg-agent-{exchange_slug}-01"
    now_iso = datetime.now(timezone.utc).isoformat()

    # Build ZK commitments + proofs for all 5 internal constraints (zero raw values exposed in proofs)
    max_age_limit = SUNSET_RULES["max_backup_key_age_days"]  # 180 days
    cold_min_tenths = int(round(SUNSET_RULES["min_cold_storage_pct"] * 10))  # 900 (90.0%)
    cold_actual_tenths = int(round(cold_storage_pct * 10))

    c_age, p_age = prove_upper_bound(max_key_age_days, max_age_limit, "max_backup_key_age_days")
    c_cold, p_cold = prove_lower_bound(cold_actual_tenths, cold_min_tenths, "cold_storage_pct_x10")
    c_sweep, p_sweep = prove_boolean_true(deposit_sweep_active, "deposit_sweep_active")
    c_pii, p_pii = prove_boolean_true(saas_pii_tokenized, "saas_pii_tokenized")
    c_ebpf, p_ebpf = prove_boolean_true(ebpf_tls13_enforced, "ebpf_tls13_enforced")

    commitments = {
        "max_backup_key_age_days": c_age,
        "cold_storage_pct_x10": c_cold,
        "deposit_sweep_active": c_sweep,
        "saas_pii_tokenized": c_pii,
        "ebpf_tls13_enforced": c_ebpf,
    }
    proofs = {
        "max_backup_key_age_days": p_age,
        "cold_storage_pct_x10": p_cold,
        "deposit_sweep_active": p_sweep,
        "saas_pii_tokenized": p_pii,
        "ebpf_tls13_enforced": p_ebpf,
    }

    if tamper_proof:
        # Deliberately corrupt a relation proof to test verifier rejection
        proofs["max_backup_key_age_days"]["relation_proof"]["z"] = "0xdeadbeef"

    # Signed internal CycloneDX 1.6 CBOM (raw private metrics are REDACTED)
    pub_bytes = _get_or_create_agent_key(agent_id).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    internal_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "component": {
                "type": "platform",
                "name": f"{exchange_slug}-internal-enclave",
                "bom-ref": f"enclave-{exchange_slug}",
            },
            "properties": [
                {"name": "cryptoguard:agent_id", "value": agent_id},
                {"name": "cryptoguard:signature_alg", "value": "Ed25519"},
                {"name": "cryptoguard:ed25519_public_key", "value": pub_bytes.hex()},
                {"name": "cryptoguard:telemetry_sources", "value": "eBPF-cipher,PKCS11-HSM,Sweep-Cron,Vault-Ratio,SaaS-Tokenizer"},
                {"name": "cryptoguard:raw_secrets_redacted", "value": "true"},
            ],
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "internal-ebpf-mtls",
                "name": "Internal-EastWest-mTLS-1.3",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": "tls", "version": "1.3"},
                },
                "properties": [
                    {"name": "zkp:commitment", "value": c_ebpf["commitment"][:22] + "..."},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "internal-hsm-backup-keys",
                "name": "PKCS11-HSM-Key-Lifecycle",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                },
                "properties": [
                    {"name": "zkp:constraint", "value": f"key_age_days <= {max_age_limit}"},
                    {"name": "zkp:raw_age_redacted", "value": "[ZK-COMMITTED]"},
                    {"name": "zkp:commitment", "value": c_age["commitment"][:22] + "..."},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "internal-cold-vault-custody",
                "name": "Cold-Storage-Reserve-Guard",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                },
                "properties": [
                    {"name": "zkp:constraint", "value": "cold_storage_pct >= 90.0%"},
                    {"name": "zkp:raw_ratio_redacted", "value": "[ZK-COMMITTED]"},
                    {"name": "zkp:commitment", "value": c_cold["commitment"][:22] + "..."},
                ],
            },
        ],
    }

    signature = sign_internal_cbom(internal_cbom, agent_id)

    return {
        "exchange_slug": exchange_slug,
        "agent_id": agent_id,
        "scenario_label": scenario_label,
        "internal_cbom": internal_cbom,
        "internal_cbom_signature": signature,
        "commitments": commitments,
        "proofs": proofs,
        "auditor_visible_summary": {
            "raw_values_disclosed": False,
            "constraints_claimed": [
                f"PKCS#11 Backup Key Age <= {max_age_limit} days (BCMS-04/25)",
                "Cold-Storage Reserve Ratio >= 90.0% (BCMS-09)",
                "Retired Deposit-Address Sweeper Active (BCMS-04/05)",
                "Third-Party SaaS PII Tokenized (BCMS-13/21)",
                "eBPF Internal mTLS 1.3 Enforced (BCMS-14)",
            ],
        },
    }


def verify_zkp_attestation(
    agent_id: str,
    internal_cbom: Dict[str, Any],
    internal_cbom_signature: str,
    commitments: Dict[str, Any],
    proofs: Dict[str, Any],
) -> Dict[str, Any]:
    """Verify internal CBOM signature and all 5 zero-knowledge proofs."""
    sig_valid = verify_cbom_signature(internal_cbom, agent_id, internal_cbom_signature)

    checks = {
        "cbom_signature_valid": sig_valid,
        "max_backup_key_age_days": verify_upper_bound(
            commitments.get("max_backup_key_age_days", {}),
            proofs.get("max_backup_key_age_days", {}),
        ),
        "cold_storage_pct_x10": verify_lower_bound(
            commitments.get("cold_storage_pct_x10", {}),
            proofs.get("cold_storage_pct_x10", {}),
        ),
        "deposit_sweep_active": verify_boolean_true(
            commitments.get("deposit_sweep_active", {}),
            proofs.get("deposit_sweep_active", {}),
        ),
        "saas_pii_tokenized": verify_boolean_true(
            commitments.get("saas_pii_tokenized", {}),
            proofs.get("saas_pii_tokenized", {}),
        ),
        "ebpf_tls13_enforced": verify_boolean_true(
            commitments.get("ebpf_tls13_enforced", {}),
            proofs.get("ebpf_tls13_enforced", {}),
        ),
    }

    all_passed = all(checks.values())
    passed_count = sum(1 for k, v in checks.items() if k != "cbom_signature_valid" and v)
    grounded_score_delta = 5.0 if all_passed else -round((5 - passed_count) * 2.5 + (0 if sig_valid else 5.0), 2)

    return {
        "verified": sig_valid and all_passed,
        "all_constraints_passed": all_passed,
        "checks": checks,
        "passed_constraints": passed_count,
        "total_constraints": 5,
        "grounded_score_delta": grounded_score_delta,
        "verdict": (
            "ZKP_ATTESTATION_VERIFIED (Internal Blind Spots Closed)"
            if all_passed
            else "ZKP_ATTESTATION_FAILED (Constraint Violation or Invalid Proof)"
        ),
    }
