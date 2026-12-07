"""Tier 2 Zero-Knowledge Proof Simulator & Verifier.

Implements genuine Pedersen commitments and non-interactive Fiat-Shamir
Schnorr Sigma protocols (including CDS94 1-out-of-2 bit OR-proofs and
homomorphic range proofs) over a 1024-bit Schnorr subgroup so an exchange can
cryptographically prove internal threshold compliance (e.g., max_key_age <= 180
days, cold_storage >= 90%, deposit sweep active, SaaS PII tokenized, eBPF TLS 1.3
enforced) WITHOUT disclosing raw key ages, reserve percentages, or key material.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any, Dict, List, Tuple

# 1024-bit safe prime p = 2*q + 1 (RFC 5114 / Oakley-derived deterministic safe prime
# or standard 1024-bit MODP prime with known subgroup order q).
# Below is RFC 5114 Section 2.1 (1024-bit MODP Group with 160-bit Prime Order Subgroup)
# where q is prime, g generates the order-q subgroup, and h is an independent generator
# derived deterministically via hash-to-subgroup (nothing-up-my-sleeve).
P_HEX = (
    "B10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C6"
    "9A6A9DCA52D23B616073E28675A23D189838EF1E2EE652C0"
    "13ECB4AEA906112324975C3CD49B83BFACCBDD7D90C4BD70"
    "98488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0"
    "A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708"
    "DF1FB2BC2E4A4371"
)
Q_HEX = "F518AA8781A8DF278ABA4E7D64B7CB9D49462353"
G_HEX = (
    "A4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507F"
    "D6406CFF14266D31266FEA1E5C41564B777E690F5504F213"
    "160217B4B01B886A5E91547F9E2749F4D7FBD7D3B9A92EE1"
    "909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28A"
    "D662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24"
    "855E6EEB22B3B2E5"
)

P = int(P_HEX, 16)
Q = int(Q_HEX, 16)
G = int(G_HEX, 16)


def _derive_h() -> int:
    """Derive second generator H in order-q subgroup with unknown log_G(H)."""
    seed = hashlib.sha256(b"CryptoGuard-Tier2-Pedersen-H-Generator-v1").digest()
    x = int.from_bytes(seed, "big") % (P - 2) + 2
    exp = (P - 1) // Q
    h = pow(x, exp, P)
    if h <= 1:
        raise RuntimeError("Invalid generator H")
    return h


H = _derive_h()
RANGE_BITS = 12  # Supports deltas in [0, 4095], covering key ages & reserve deltas cleanly


def _hash_challenge(*parts: Any) -> int:
    """Fiat-Shamir challenge hash mapped into Z_q."""
    hasher = hashlib.sha256()
    for part in parts:
        hasher.update(str(part).encode("utf-8"))
        hasher.update(b"|")
    return int.from_bytes(hasher.digest(), "big") % Q


def pedersen_commit(value: int, blinding: int | None = None) -> Tuple[int, int]:
    """Compute Pedersen commitment C = g^value * h^blinding mod p."""
    r = blinding if blinding is not None else secrets.randbelow(Q - 1) + 1
    v_mod = value % Q
    c = (pow(G, v_mod, P) * pow(H, r, P)) % P
    return c, r


def _prove_bit_or(bit: int, r_bit: int, c_bit: int, label: str) -> Dict[str, str]:
    """CDS94 Sigma OR-proof that committed bit b in {0, 1} without revealing b."""
    if bit not in (0, 1):
        raise ValueError("Bit must be 0 or 1")

    g_inv = pow(G, P - 2, P)
    # Statement 0: c_bit = h^r0  (b=0)
    # Statement 1: c_bit * g^-1 = h^r1 (b=1)
    y0 = c_bit
    y1 = (c_bit * g_inv) % P

    if bit == 0:
        w0 = secrets.randbelow(Q - 1) + 1
        a0 = pow(H, w0, P)
        e1 = secrets.randbelow(Q - 1) + 1
        z1 = secrets.randbelow(Q - 1) + 1
        a1 = (pow(H, z1, P) * pow(pow(y1, e1, P), P - 2, P)) % P
        e = _hash_challenge("BIT_OR", label, c_bit, a0, a1)
        e0 = (e - e1) % Q
        z0 = (w0 + e0 * r_bit) % Q
    else:
        w1 = secrets.randbelow(Q - 1) + 1
        a1 = pow(H, w1, P)
        e0 = secrets.randbelow(Q - 1) + 1
        z0 = secrets.randbelow(Q - 1) + 1
        a0 = (pow(H, z0, P) * pow(pow(y0, e0, P), P - 2, P)) % P
        e = _hash_challenge("BIT_OR", label, c_bit, a0, a1)
        e1 = (e - e0) % Q
        z1 = (w1 + e1 * r_bit) % Q

    return {
        "a0": hex(a0),
        "a1": hex(a1),
        "e0": hex(e0),
        "e1": hex(e1),
        "z0": hex(z0),
        "z1": hex(z1),
    }


def _verify_bit_or(c_bit: int, proof: Dict[str, str], label: str) -> bool:
    """Verify CDS94 Sigma OR-proof that c_bit commits to 0 or 1."""
    try:
        a0 = int(proof["a0"], 16)
        a1 = int(proof["a1"], 16)
        e0 = int(proof["e0"], 16)
        e1 = int(proof["e1"], 16)
        z0 = int(proof["z0"], 16)
        z1 = int(proof["z1"], 16)
    except (KeyError, ValueError):
        return False

    e = _hash_challenge("BIT_OR", label, c_bit, a0, a1)
    if (e0 + e1) % Q != e:
        return False

    g_inv = pow(G, P - 2, P)
    y0 = c_bit
    y1 = (c_bit * g_inv) % P

    lhs0 = pow(H, z0, P)
    rhs0 = (a0 * pow(y0, e0, P)) % P
    lhs1 = pow(H, z1, P)
    rhs1 = (a1 * pow(y1, e1, P)) % P
    return lhs0 == rhs0 and lhs1 == rhs1


def _prove_blinding_equality(y: int, r_diff: int, label: str) -> Dict[str, str]:
    """Schnorr proof of knowledge of r_diff such that y = h^r_diff mod p."""
    w = secrets.randbelow(Q - 1) + 1
    a = pow(H, w, P)
    e = _hash_challenge("SCH_EQ", label, y, a)
    z = (w + e * r_diff) % Q
    return {"a": hex(a), "z": hex(z)}


def _verify_blinding_equality(y: int, proof: Dict[str, str], label: str) -> bool:
    """Verify Schnorr proof that y = h^r_diff mod p."""
    try:
        a = int(proof["a"], 16)
        z = int(proof["z"], 16)
    except (KeyError, ValueError):
        return False
    e = _hash_challenge("SCH_EQ", label, y, a)
    return pow(H, z, P) == (a * pow(y, e, P)) % P


def prove_upper_bound(secret_val: int, upper_bound: int, label: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Prove 0 <= secret_val <= upper_bound in ZK using delta = upper_bound - secret_val."""
    c_val, r_val = pedersen_commit(secret_val)
    delta = upper_bound - secret_val
    is_feasible = 0 <= delta < (1 << RANGE_BITS) and secret_val >= 0

    # If infeasible (e.g. non-compliant exchange), we generate a dummy/unprovable proof
    # structure so the simulator demonstrates honest prover failure / verifier rejection.
    effective_delta = delta if is_feasible else (1 << RANGE_BITS) - 1
    bit_commitments: List[str] = []
    bit_proofs: List[Dict[str, str]] = []
    r_sum = 0

    for j in range(RANGE_BITS):
        b_j = (effective_delta >> j) & 1
        c_bj, r_bj = pedersen_commit(b_j)
        r_sum = (r_sum + (1 << j) * r_bj) % Q
        bit_commitments.append(hex(c_bj))
        bit_proofs.append(_prove_bit_or(b_j, r_bj, c_bj, f"{label}:bit{j}"))

    # Homomorphic relation: g^upper_bound * C_val^-1 should equal prod_j C_bj^(2^j) * h^(-r_val - r_sum)
    # Specifically, Y = (g^upper_bound * C_val^-1) * (prod_j C_bj^(2^j))^-1 = h^(-r_val - r_sum)
    c_delta_expected = (pow(G, upper_bound, P) * pow(c_val, P - 2, P)) % P
    c_bits_agg = 1
    for j, cb_hex in enumerate(bit_commitments):
        c_bits_agg = (c_bits_agg * pow(int(cb_hex, 16), 1 << j, P)) % P

    y_rel = (c_delta_expected * pow(c_bits_agg, P - 2, P)) % P
    r_rel = (-r_val - r_sum) % Q
    rel_proof = _prove_blinding_equality(y_rel, r_rel, f"{label}:rel") if is_feasible else {"a": "0x1", "z": "0x1"}

    commitment_obj = {
        "label": label,
        "type": "upper_bound",
        "bound": upper_bound,
        "commitment": hex(c_val),
        "bit_commitments": bit_commitments,
    }
    proof_obj = {
        "bit_proofs": bit_proofs,
        "relation_proof": rel_proof,
    }
    return commitment_obj, proof_obj


def verify_upper_bound(commitment_obj: Dict[str, Any], proof_obj: Dict[str, Any]) -> bool:
    """Verify ZK upper-bound proof (secret <= bound) without learning secret."""
    try:
        label = commitment_obj["label"]
        upper_bound = int(commitment_obj["bound"])
        c_val = int(commitment_obj["commitment"], 16)
        bit_commitments = commitment_obj["bit_commitments"]
        bit_proofs = proof_obj["bit_proofs"]
        rel_proof = proof_obj["relation_proof"]
    except (KeyError, ValueError, TypeError):
        return False

    if len(bit_commitments) != RANGE_BITS or len(bit_proofs) != RANGE_BITS:
        return False

    c_bits_agg = 1
    for j, (cb_hex, bp) in enumerate(zip(bit_commitments, bit_proofs)):
        c_bj = int(cb_hex, 16)
        if not _verify_bit_or(c_bj, bp, f"{label}:bit{j}"):
            return False
        c_bits_agg = (c_bits_agg * pow(c_bj, 1 << j, P)) % P

    c_delta_expected = (pow(G, upper_bound, P) * pow(c_val, P - 2, P)) % P
    y_rel = (c_delta_expected * pow(c_bits_agg, P - 2, P)) % P
    return _verify_blinding_equality(y_rel, rel_proof, f"{label}:rel")


def prove_lower_bound(secret_val: int, lower_bound: int, label: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Prove secret_val >= lower_bound in ZK using delta = secret_val - lower_bound >= 0."""
    c_val, r_val = pedersen_commit(secret_val)
    delta = secret_val - lower_bound
    is_feasible = 0 <= delta < (1 << RANGE_BITS)

    effective_delta = delta if is_feasible else (1 << RANGE_BITS) - 1
    bit_commitments: List[str] = []
    bit_proofs: List[Dict[str, str]] = []
    r_sum = 0

    for j in range(RANGE_BITS):
        b_j = (effective_delta >> j) & 1
        c_bj, r_bj = pedersen_commit(b_j)
        r_sum = (r_sum + (1 << j) * r_bj) % Q
        bit_commitments.append(hex(c_bj))
        bit_proofs.append(_prove_bit_or(b_j, r_bj, c_bj, f"{label}:bit{j}"))

    # C_val * g^-lower_bound = prod_j C_bj^(2^j) * h^(r_val - r_sum)
    c_delta_expected = (c_val * pow(pow(G, lower_bound, P), P - 2, P)) % P
    c_bits_agg = 1
    for j, cb_hex in enumerate(bit_commitments):
        c_bits_agg = (c_bits_agg * pow(int(cb_hex, 16), 1 << j, P)) % P

    y_rel = (c_delta_expected * pow(c_bits_agg, P - 2, P)) % P
    r_rel = (r_val - r_sum) % Q
    rel_proof = _prove_blinding_equality(y_rel, r_rel, f"{label}:rel") if is_feasible else {"a": "0x1", "z": "0x1"}

    commitment_obj = {
        "label": label,
        "type": "lower_bound",
        "bound": lower_bound,
        "commitment": hex(c_val),
        "bit_commitments": bit_commitments,
    }
    proof_obj = {
        "bit_proofs": bit_proofs,
        "relation_proof": rel_proof,
    }
    return commitment_obj, proof_obj


def verify_lower_bound(commitment_obj: Dict[str, Any], proof_obj: Dict[str, Any]) -> bool:
    """Verify ZK lower-bound proof (secret >= bound) without learning secret."""
    try:
        label = commitment_obj["label"]
        lower_bound = int(commitment_obj["bound"])
        c_val = int(commitment_obj["commitment"], 16)
        bit_commitments = commitment_obj["bit_commitments"]
        bit_proofs = proof_obj["bit_proofs"]
        rel_proof = proof_obj["relation_proof"]
    except (KeyError, ValueError, TypeError):
        return False

    if len(bit_commitments) != RANGE_BITS or len(bit_proofs) != RANGE_BITS:
        return False

    c_bits_agg = 1
    for j, (cb_hex, bp) in enumerate(zip(bit_commitments, bit_proofs)):
        c_bj = int(cb_hex, 16)
        if not _verify_bit_or(c_bj, bp, f"{label}:bit{j}"):
            return False
        c_bits_agg = (c_bits_agg * pow(c_bj, 1 << j, P)) % P

    c_delta_expected = (c_val * pow(pow(G, lower_bound, P), P - 2, P)) % P
    y_rel = (c_delta_expected * pow(c_bits_agg, P - 2, P)) % P
    return _verify_blinding_equality(y_rel, rel_proof, f"{label}:rel")


def prove_boolean_true(flag: bool, label: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Prove committed boolean flag == 1 in ZK without revealing blinding."""
    val = 1 if flag else 0
    c_val, r_val = pedersen_commit(val)
    y = (c_val * pow(G, P - 2, P)) % P
    proof = _prove_blinding_equality(y, r_val, f"{label}:bool") if flag else {"a": "0x1", "z": "0x1"}
    return {"label": label, "type": "boolean_true", "bound": 1, "commitment": hex(c_val)}, proof


def verify_boolean_true(commitment_obj: Dict[str, Any], proof_obj: Dict[str, Any]) -> bool:
    """Verify ZK proof that committed boolean == 1."""
    try:
        label = commitment_obj["label"]
        c_val = int(commitment_obj["commitment"], 16)
    except (KeyError, ValueError, TypeError):
        return False
    y = (c_val * pow(G, P - 2, P)) % P
    return _verify_blinding_equality(y, proof_obj, f"{label}:bool")
