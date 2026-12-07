"""Tier 2 Mock Exchange Internal Agent & Verifier.

Models internal telemetry monitors (eBPF cipher monitor, PKCS#11 HSM key-metadata
wrapper, retired-wallet deposit-address sweeper, hot/cold reserve monitor, and
SaaS PII tokenizer), emits a signed internal CycloneDX 1.6 CBOM with raw secrets
redacted, and generates/verifies non-interactive Zero-Knowledge Proofs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from app.config import SUNSET_RULES
from app.zkp.zk_prover import (
    prove_boolean_true,
    prove_lower_bound,
    prove_upper_bound,
    verify_boolean_true,
    verify_lower_bound,
    verify_upper_bound,
)

# Shared demo agent signing key (simulating hardware-backed attestation key)
_AGENT_SIGNING_SECRET = b"CryptoGuard-Internal-HSM-Attestation-Key-v1"


def _canonical_json(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_internal_cbom(cbom: Dict[str, Any], agent_id: str) -> str:
    """Sign internal CBOM using HMAC-SHA256 representing HSM attestation signature."""
    payload = _canonical_json({"agent_id": agent_id, "cbom": cbom})
    return hmac.new(_AGENT_SIGNING_SECRET, payload, hashlib.sha256).hexdigest()


def verify_cbom_signature(cbom: Dict[str, Any], agent_id: str, signature: str) -> bool:
    expected = sign_internal_cbom(cbom, agent_id)
    return hmac.compare_digest(expected, signature)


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
