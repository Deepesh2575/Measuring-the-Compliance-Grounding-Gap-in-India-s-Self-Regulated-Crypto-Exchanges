"""Pedagogical retired-key signature example; not a custody attestation."""

from __future__ import annotations

from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def run_legacy_key_verification_demo() -> dict[str, Any]:
    """Sign with a generated legacy key and detect rejection by the rotated key."""
    legacy_private_key = Ed25519PrivateKey.generate()
    active_private_key = Ed25519PrivateKey.generate()
    message = b"pedagogical legacy-key verification example"
    signature = legacy_private_key.sign(message)

    legacy_public_key = legacy_private_key.public_key()
    active_public_key = active_private_key.public_key()
    valid_under_legacy_key = True
    legacy_public_key.verify(signature, message)
    try:
        active_public_key.verify(signature, message)
        valid_under_active_key = True
    except InvalidSignature:
        valid_under_active_key = False

    legacy_fingerprint = (
        legacy_public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )[:8]
        .hex()
    )
    return {
        "label": "PEDAGOGICAL_ONLY_NOT_A_REAL_CUSTODY_SYSTEM",
        "algorithm": "Ed25519",
        "legacy_key_fingerprint_prefix": legacy_fingerprint,
        "key_generation_performed": True,
        "signed_with_legacy_key": True,
        "signature_valid_under_legacy_key": valid_under_legacy_key,
        "verification_with_rotated_active_key": valid_under_active_key,
        "legacy_key_verification_failure_detected": not valid_under_active_key,
        "private_key_material_disclosed": False,
    }
