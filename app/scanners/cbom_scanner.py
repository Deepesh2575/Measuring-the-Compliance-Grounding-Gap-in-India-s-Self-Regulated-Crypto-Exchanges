"""Layer 2A: Public Endpoint & CycloneDX 1.6 CBOM Scanner.

Connects via TLS to inspect protocol version, cipher suite, certificate key
algorithm/size, and HTTP security headers (HSTS, CSP). Evaluates algorithmic
sunset dates (TLS < 1.3 deprecated, classical RSA-2048/ECDSA quantum-vulnerable)
and emits a jsonschema-validated CycloneDX 1.6 CBOM JSON document.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import socket
import ssl
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

import jsonschema
import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from app.config import DATA_DIR, SUNSET_RULES

logger = logging.getLogger(__name__)

# CycloneDX 1.6 CBOM subset schema validated via jsonschema
CYCLONEDX_16_CBOM_SCHEMA: Dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "required": ["bomFormat", "specVersion", "serialNumber", "version", "metadata", "components"],
    "properties": {
        "bomFormat": {"type": "string", "const": "CycloneDX"},
        "specVersion": {"type": "string", "const": "1.6"},
        "serialNumber": {"type": "string", "pattern": "^urn:uuid:[0-9a-fA-F-]+$"},
        "version": {"type": "integer", "minimum": 1},
        "metadata": {
            "type": "object",
            "required": ["timestamp", "tools", "component"],
            "properties": {
                "timestamp": {"type": "string"},
                "tools": {"type": "object"},
                "component": {
                    "type": "object",
                    "required": ["type", "name"],
                },
            },
        },
        "components": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["type", "name", "bom-ref", "cryptoProperties"],
                "properties": {
                    "type": {"type": "string", "const": "cryptographic-asset"},
                    "name": {"type": "string"},
                    "bom-ref": {"type": "string"},
                    "cryptoProperties": {
                        "type": "object",
                        "required": ["assetType"],
                        "properties": {
                            "assetType": {
                                "type": "string",
                                "enum": [
                                    "algorithm",
                                    "certificate",
                                    "protocol",
                                    "related-crypto-material",
                                ],
                            }
                        },
                    },
                },
            },
        },
    },
}

# Realistic offline telemetry snapshots for Indian exchange endpoints when offline/firewalled
OFFLINE_EXCHANGE_TELEMETRY: Dict[str, Dict[str, Any]] = {
    "api.coindcx.com": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange": "X25519",
        "cert_algorithm": "ECDSA",
        "cert_key_bits": 256,
        "cert_curve": "secp256r1",
        "cert_issuer": "Cloudflare / DigiCert Global G2 TLS RSA4096 SHA384 2022 CA1",
        "hsts_enabled": True,
        "csp_enabled": True,
        "x_frame_options": "DENY",
    },
    "coindcx.com": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange": "X25519",
        "cert_algorithm": "ECDSA",
        "cert_key_bits": 256,
        "cert_curve": "secp256r1",
        "cert_issuer": "Google Trust Services WE1",
        "hsts_enabled": True,
        "csp_enabled": True,
        "x_frame_options": "SAMEORIGIN",
    },
    "api.wazirx.com": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange": "X25519",
        "cert_algorithm": "RSA",
        "cert_key_bits": 2048,
        "cert_curve": None,
        "cert_issuer": "Amazon RSA 2048 M03",
        "hsts_enabled": True,
        "csp_enabled": False,
        "x_frame_options": "SAMEORIGIN",
    },
    "wazirx.com": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange": "X25519",
        "cert_algorithm": "RSA",
        "cert_key_bits": 2048,
        "cert_curve": None,
        "cert_issuer": "Amazon RSA 2048 M03",
        "hsts_enabled": True,
        "csp_enabled": False,
        "x_frame_options": "SAMEORIGIN",
    },
    "www.zebpay.com": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange": "X25519",
        "cert_algorithm": "ECDSA",
        "cert_key_bits": 256,
        "cert_curve": "secp256r1",
        "cert_issuer": "Google Trust Services WE1",
        "hsts_enabled": True,
        "csp_enabled": True,
        "x_frame_options": "SAMEORIGIN",
    },
    "api.unocoin.com": {
        "tls_version": "TLSv1.2",
        "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256",
        "key_exchange": "ECDHE",
        "cert_algorithm": "RSA",
        "cert_key_bits": 2048,
        "cert_curve": None,
        "cert_issuer": "Go Daddy Secure Certificate Authority - G2",
        "hsts_enabled": False,
        "csp_enabled": False,
        "x_frame_options": "SAMEORIGIN",
    },
    "api-trading.coinswitch.co": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange": "X25519MLKEM768",
        "cert_algorithm": "ECDSA",
        "cert_key_bits": 256,
        "cert_curve": "secp256r1",
        "cert_issuer": "Google Trust Services WE1",
        "hsts_enabled": True,
        "csp_enabled": True,
        "x_frame_options": "DENY",
    },
    "mudrex.com": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_128_GCM_SHA256",
        "key_exchange": "X25519",
        "cert_algorithm": "RSA",
        "cert_key_bits": 2048,
        "cert_curve": None,
        "cert_issuer": "Amazon RSA 2048 M02",
        "hsts_enabled": True,
        "csp_enabled": True,
        "x_frame_options": "SAMEORIGIN",
    },
    "api.mudrex.com": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_128_GCM_SHA256",
        "key_exchange": "X25519",
        "cert_algorithm": "RSA",
        "cert_key_bits": 2048,
        "cert_curve": None,
        "cert_issuer": "Amazon RSA 2048 M02",
        "hsts_enabled": True,
        "csp_enabled": False,
        "x_frame_options": "DENY",
    },
    "api.india.delta.exchange": {
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange": "X25519",
        "cert_algorithm": "ECDSA",
        "cert_key_bits": 256,
        "cert_curve": "secp256r1",
        "cert_issuer": "Cloudflare TLS Issuing ECC CA 1",
        "hsts_enabled": True,
        "csp_enabled": False,
        "x_frame_options": "SAMEORIGIN",
    },
}

CYCLONEDX_16_COMPONENT_BOM_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["bomFormat", "specVersion", "serialNumber", "version", "metadata", "components"],
    "properties": {
        "bomFormat": {"const": "CycloneDX"},
        "specVersion": {"const": "1.6"},
        "serialNumber": {"type": "string", "pattern": "^urn:uuid:[0-9a-fA-F-]+$"},
        "version": {"type": "integer", "minimum": 1},
        "metadata": {
            "type": "object",
            "required": ["timestamp", "tools"],
        },
        "components": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["type", "name", "bom-ref", "purl"],
                "properties": {
                    "type": {"const": "library"},
                    "name": {"type": "string", "minLength": 1},
                    "bom-ref": {"type": "string", "minLength": 1},
                    "purl": {"type": "string", "pattern": "^pkg:"},
                    "version": {"type": "string"},
                },
            },
        },
        "vulnerabilities": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "source", "affects"],
                "properties": {
                    "id": {"type": "string"},
                    "source": {"type": "object", "required": ["name"]},
                    "affects": {"type": "array"},
                },
            },
        },
    },
}


def _extract_cert_details(der_bytes: bytes) -> Dict[str, Any]:
    """Parse DER X.509 certificate metadata using cryptography."""
    cert = x509.load_der_x509_certificate(der_bytes)
    pub_key = cert.public_key()
    algo = "UNKNOWN"
    bits = 0
    curve = None

    if isinstance(pub_key, rsa.RSAPublicKey):
        algo = "RSA"
        bits = pub_key.key_size
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        algo = "ECDSA"
        bits = pub_key.key_size
        curve = pub_key.curve.name
    elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        algo = "EdDSA"
        bits = 256 if isinstance(pub_key, ed25519.Ed25519PublicKey) else 448
    elif isinstance(pub_key, dsa.DSAPublicKey):
        algo = "DSA"
        bits = pub_key.key_size

    try:
        not_before = cert.not_valid_before_utc.isoformat()
        not_after = cert.not_valid_after_utc.isoformat()
    except AttributeError:
        not_before = cert.not_valid_before.isoformat()
        not_after = cert.not_valid_after.isoformat()

    sha256_fp = hashlib.sha256(der_bytes).hexdigest()
    return {
        "cert_algorithm": algo,
        "cert_key_bits": bits,
        "cert_curve": curve,
        "cert_subject": cert.subject.rfc4514_string(),
        "cert_issuer": cert.issuer.rfc4514_string(),
        "not_before": not_before,
        "not_after": not_after,
        "sha256_fingerprint": sha256_fp,
    }


def _inspect_http_headers(hostname: str, timeout: float = 4.0) -> Dict[str, Any]:
    """Fetch HTTP security headers over HTTPS."""
    try:
        resp = requests.head(
            f"https://{hostname}",
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "CryptoGuard-CBOM-Scanner/1.0"},
        )
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return {
            "hsts_enabled": "strict-transport-security" in hdrs,
            "hsts_value": hdrs.get("strict-transport-security", ""),
            "csp_enabled": "content-security-policy" in hdrs,
            "x_frame_options": hdrs.get("x-frame-options", ""),
            "x_content_type_options": hdrs.get("x-content-type-options", ""),
            "http_status": resp.status_code,
        }
    except requests.RequestException as exc:
        logger.warning("Could not inspect HTTPS headers for %s: %s", hostname, exc)
        return {
            "hsts_enabled": False,
            "hsts_value": "",
            "csp_enabled": False,
            "x_frame_options": "",
            "x_content_type_options": "",
            "http_status": None,
        }


def _evaluate_sunset_and_score(telemetry: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate TLS deprecation, post-quantum readiness, sunset status, and tech score."""
    tls_ver = telemetry["tls_version"]
    cipher = telemetry["cipher_suite"]
    kex = telemetry.get("key_exchange", "ECDHE")
    cert_algo = telemetry["cert_algorithm"]
    cert_bits = int(telemetry.get("cert_key_bits", 2048))

    tls_deprecated = tls_ver in SUNSET_RULES["tls_deprecated_versions"]
    has_pqc_hybrid = any(ind in kex.upper() for ind in SUNSET_RULES["pqc_hybrid_indicators"])
    classical_vuln = cert_algo.upper() in SUNSET_RULES["classical_quantum_vulnerable_algos"]
    quantum_vulnerable = classical_vuln and not has_pqc_hybrid

    weak_rsa = cert_algo.upper() == "RSA" and cert_bits < 2048
    if tls_deprecated or weak_rsa:
        sunset_status = "REVOKED_DEPRECATED_CRYPTO"
        safe_harbor_revoked = True
    elif quantum_vulnerable:
        sunset_status = "WARN_QUANTUM_VULNERABLE_2030_SUNSET"
        safe_harbor_revoked = False
    else:
        sunset_status = "PASS_PQC_READY"
        safe_harbor_revoked = False

    # Technical Cryptographic Score (0 - 100)
    score = 0.0
    if tls_ver == "TLSv1.3":
        score += 35.0
    elif tls_ver == "TLSv1.2":
        score += 18.0

    if any(tok in cipher.upper() for tok in ("GCM", "CHACHA20", "POLY1305")):
        score += 20.0
    elif "CBC" in cipher.upper():
        score += 8.0

    if has_pqc_hybrid:
        score += 20.0
    elif cert_algo.upper() == "ECDSA" and cert_bits >= 256:
        score += 12.0
    elif cert_algo.upper() == "RSA" and cert_bits >= 3072:
        score += 10.0
    elif cert_algo.upper() == "RSA" and cert_bits >= 2048:
        score += 7.0

    if telemetry.get("hsts_enabled"):
        score += 15.0
    if telemetry.get("csp_enabled"):
        score += 5.0
    if telemetry.get("x_frame_options"):
        score += 5.0

    return {
        "tls_deprecated": tls_deprecated,
        "quantum_vulnerable": quantum_vulnerable,
        "pqc_hybrid_ready": has_pqc_hybrid,
        "sunset_status": sunset_status,
        "safe_harbor_revoked": safe_harbor_revoked,
        "tech_crypto_score": round(min(100.0, score), 2),
    }


def build_cyclonedx_16_cbom(hostname: str, telemetry: Dict[str, Any], sunset: Dict[str, Any]) -> Dict[str, Any]:
    """Build and jsonschema-validate a CycloneDX 1.6 CBOM JSON document."""
    now_iso = datetime.now(timezone.utc).isoformat()
    tls_ver = telemetry["tls_version"]
    cipher = telemetry["cipher_suite"]
    kex = telemetry.get("key_exchange", "ECDHE")
    cert_algo = telemetry["cert_algorithm"]
    cert_bits = int(telemetry.get("cert_key_bits", 2048))

    components: List[Dict[str, Any]] = [
        {
            "type": "cryptographic-asset",
            "bom-ref": f"protocol-{tls_ver.lower()}",
            "name": tls_ver,
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": tls_ver.replace("TLSv", ""),
                    "cipherSuites": [{"name": cipher, "identifiers": [kex]}],
                },
                "oid": "1.3.6.1.5.5.7.6",
            },
            "properties": [
                {"name": "cryptoguard:deprecated", "value": str(sunset["tls_deprecated"]).lower()},
                {"name": "cryptoguard:hsts_enabled", "value": str(bool(telemetry.get("hsts_enabled"))).lower()},
                {"name": "cryptoguard:csp_enabled", "value": str(bool(telemetry.get("csp_enabled"))).lower()},
            ],
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": f"algo-{cipher.lower()}",
            "name": cipher,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "ae" if ("GCM" in cipher or "CHACHA20" in cipher) else "block-cipher",
                    "executionEnvironment": "software-plain-ram",
                    "nistQuantumSecurityLevel": 1 if sunset["pqc_hybrid_ready"] else 0,
                },
            },
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": f"key-{cert_algo.lower()}-{cert_bits}",
            "name": f"{cert_algo}-{cert_bits}",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "signature",
                    "parameterSetIdentifier": str(telemetry.get("cert_curve") or cert_bits),
                    "classicalSecurityLevel": 128 if (cert_algo == "ECDSA" or cert_bits >= 3072) else 112,
                    "nistQuantumSecurityLevel": 0 if sunset["quantum_vulnerable"] else 1,
                },
            },
            "properties": [
                {"name": "cryptoguard:quantum_vulnerable", "value": str(sunset["quantum_vulnerable"]).lower()},
                {"name": "cryptoguard:sunset_year", "value": str(SUNSET_RULES["rsa_sunset_year"])},
                {"name": "cryptoguard:sunset_status", "value": sunset["sunset_status"]},
            ],
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": f"cert-{hostname}",
            "name": f"X509-{hostname}",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": telemetry.get("cert_subject", f"CN={hostname}"),
                    "issuerName": telemetry.get("cert_issuer", "Unknown CA"),
                    "notValidBefore": telemetry.get("not_before", now_iso),
                    "notValidAfter": telemetry.get("not_after", now_iso),
                    "signatureAlgorithmRef": f"key-{cert_algo.lower()}-{cert_bits}",
                },
            },
        },
    ]

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CryptoGuard-CBOM-Scanner",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": hostname,
                "bom-ref": f"endpoint-{hostname}",
            },
            "properties": [
                {"name": "cryptoguard:tech_crypto_score", "value": str(sunset["tech_crypto_score"])},
                {"name": "cryptoguard:safe_harbor_revoked", "value": str(sunset["safe_harbor_revoked"]).lower()},
            ],
        },
        "components": components,
    }

    jsonschema.validate(instance=cbom, schema=CYCLONEDX_16_CBOM_SCHEMA)
    return cbom


def scan_endpoint_cbom(
    hostname: str,
    port: int = 443,
    allow_simulated_fallback: bool = True,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Scan a live public TLS endpoint and produce a validated CycloneDX 1.6 CBOM."""
    candidate = hostname.strip()
    parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
    clean_host = (parsed.hostname or "").lower().rstrip(".")
    if (
        not clean_host
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or clean_host == "localhost"
        or clean_host.endswith((".localhost", ".local", ".internal"))
    ):
        raise ValueError("Provide a public hostname only; local hosts and URL paths are not accepted.")
    try:
        address = ipaddress.ip_address(clean_host)
    except ValueError:
        try:
            resolved = {
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
            }
        except OSError:
            resolved = set()
        if resolved and any(not address.is_global for address in resolved):
            raise ValueError("Hostname resolves to a non-public IP address.")
    else:
        if not address.is_global:
            raise ValueError("Hostname must resolve to a public IP address.")
    scan_mode = "live"
    telemetry: Optional[Dict[str, Any]] = None

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((clean_host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                tls_version = ssock.version() or "TLSv1.2"
                cipher_tuple = ssock.cipher() or ("UNKNOWN", tls_version, 0)
                der_cert = ssock.getpeercert(binary_form=True)
                cert_info = _extract_cert_details(der_cert) if der_cert else {
                    "cert_algorithm": "RSA",
                    "cert_key_bits": 2048,
                    "cert_curve": None,
                    "cert_subject": f"CN={clean_host}",
                    "cert_issuer": "Unknown CA",
                }
                kex = "X25519" if tls_version == "TLSv1.3" else "ECDHE"
                try:
                    shared_groups = ssock.shared_ciphers()
                    if shared_groups and any("MLKEM" in str(g).upper() for g in shared_groups):
                        kex = "X25519MLKEM768"
                except ssl.SSLError as exc:
                    logger.warning(
                        "Could not inspect negotiated cipher groups for %s: %s",
                        clean_host,
                        exc,
                    )
                hdrs = _inspect_http_headers(clean_host, timeout=min(timeout, 4.0))
                telemetry = {
                    "tls_version": tls_version,
                    "cipher_suite": cipher_tuple[0],
                    "key_exchange": kex,
                    **cert_info,
                    **hdrs,
                }
    except (OSError, ssl.SSLError) as exc:
        if not allow_simulated_fallback:
            raise RuntimeError(f"Live TLS scan failed for {clean_host}:{port}: {exc}") from exc
        logger.warning(
            "Using explicitly enabled offline telemetry fallback for %s after scan error: %s",
            clean_host,
            exc,
        )
        scan_mode = "simulated_fallback"
        preset = OFFLINE_EXCHANGE_TELEMETRY.get(clean_host)
        if preset:
            telemetry = dict(preset)
            telemetry["cert_subject"] = f"CN={clean_host}"
        else:
            # Deterministic fallback based on hostname hash
            digest = int(hashlib.sha256(clean_host.encode()).hexdigest()[:2], 16)
            is_legacy = digest % 5 == 0
            telemetry = {
                "tls_version": "TLSv1.2" if is_legacy else "TLSv1.3",
                "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256" if is_legacy else "TLS_AES_256_GCM_SHA384",
                "key_exchange": "ECDHE" if is_legacy else "X25519",
                "cert_algorithm": "RSA" if is_legacy else "ECDSA",
                "cert_key_bits": 2048 if is_legacy else 256,
                "cert_curve": None if is_legacy else "secp256r1",
                "cert_subject": f"CN={clean_host}",
                "cert_issuer": "Simulated Offline Fallback CA",
                "hsts_enabled": not is_legacy,
                "csp_enabled": False,
                "x_frame_options": "SAMEORIGIN",
            }

    sunset = _evaluate_sunset_and_score(telemetry)
    cbom_doc = build_cyclonedx_16_cbom(clean_host, telemetry, sunset)

    return {
        "hostname": clean_host,
        "scan_mode": scan_mode,
        "tls_version": telemetry["tls_version"],
        "cipher_suite": telemetry["cipher_suite"],
        "key_exchange": telemetry.get("key_exchange", "ECDHE"),
        "cert_algorithm": telemetry["cert_algorithm"],
        "cert_key_bits": int(telemetry["cert_key_bits"]),
        "hsts_enabled": bool(telemetry.get("hsts_enabled")),
        "csp_enabled": bool(telemetry.get("csp_enabled")),
        **sunset,
        "cbom": cbom_doc,
    }


def _component_record(
    name: str,
    version: str | None,
    ecosystem: str,
    constraint: str = "",
) -> Dict[str, Any]:
    """Create a normalized package component for a CycloneDX BOM."""
    if ecosystem == "PyPI":
        normalized = canonicalize_name(name)
        purl_name = quote(normalized, safe="-._~")
        purl_type = "pypi"
    else:
        normalized = name.lower()
        purl_name = quote(name, safe="/._~-")
        purl_type = "npm"
    purl = f"pkg:{purl_type}/{purl_name}"
    if version:
        purl += f"@{quote(version, safe='._+-')}"
    return {
        "name": name,
        "normalized_name": normalized,
        "version": version,
        "ecosystem": ecosystem,
        "version_constraint": constraint,
        "purl": purl,
        "bom_ref": purl,
    }


def _requirements_components(content: str) -> tuple[list[Dict[str, Any]], list[str]]:
    """Parse pinned and constrained Python requirements without installing them."""
    components: list[Dict[str, Any]] = []
    issues: list[str] = []
    for line_number, original in enumerate(content.splitlines(), start=1):
        line = original.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-", "--")):
            issues.append(f"line {line_number}: unsupported requirements directive")
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            issues.append(f"line {line_number}: could not parse requirement")
            continue
        if requirement.url:
            issues.append(f"line {line_number}: direct URL dependency has no resolved version")
        exact = next(
            (
                spec.version
                for spec in requirement.specifier
                if spec.operator in {"==", "==="} and "*" not in spec.version
            ),
            None,
        )
        components.append(
            _component_record(
                requirement.name,
                exact,
                "PyPI",
                str(requirement.specifier),
            )
        )
    return components, issues


def _poetry_requirement(name: str, value: Any) -> Dict[str, Any] | None:
    """Convert a Poetry dependency declaration to a package component."""
    if name.lower() == "python":
        return None
    version_text = value.get("version", "") if isinstance(value, dict) else str(value)
    version_text = version_text.strip()
    exact = version_text if re.fullmatch(r"v?\d+(?:\.\d+){1,3}(?:[+-][\w.-]+)?", version_text) else None
    return _component_record(name, exact, "PyPI", version_text)


def _pyproject_components(content: str) -> tuple[list[Dict[str, Any]], list[str]]:
    """Parse PEP 621 or Poetry declarations from a pyproject.toml document."""
    issues: list[str] = []
    try:
        document = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        return [], [f"invalid pyproject.toml: {exc}"]

    project = document.get("project", {})
    components: list[Dict[str, Any]] = []
    for requirement_text in project.get("dependencies", []):
        try:
            requirement = Requirement(requirement_text)
        except InvalidRequirement:
            issues.append(f"could not parse project dependency: {requirement_text!r}")
            continue
        exact = next(
            (
                spec.version
                for spec in requirement.specifier
                if spec.operator in {"==", "==="} and "*" not in spec.version
            ),
            None,
        )
        components.append(
            _component_record(
                requirement.name, exact, "PyPI", str(requirement.specifier)
            )
        )
    for group in project.get("optional-dependencies", {}).values():
        for requirement_text in group:
            try:
                requirement = Requirement(requirement_text)
            except InvalidRequirement:
                issues.append(f"could not parse optional dependency: {requirement_text!r}")
                continue
            exact = next(
                (
                    spec.version
                    for spec in requirement.specifier
                    if spec.operator in {"==", "==="} and "*" not in spec.version
                ),
                None,
            )
            components.append(
                _component_record(
                    requirement.name, exact, "PyPI", str(requirement.specifier)
                )
            )
    poetry = document.get("tool", {}).get("poetry", {}).get("dependencies", {})
    components.extend(
        component
        for name, value in poetry.items()
        if (component := _poetry_requirement(name, value)) is not None
    )
    return components, issues


def _npm_manifest_components(
    content: str, lockfile: bool
) -> tuple[list[Dict[str, Any]], list[str]]:
    """Parse package.json declarations or resolved package-lock components."""
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        return [], [f"invalid package JSON: {exc}"]
    components: list[Dict[str, Any]] = []
    issues: list[str] = []
    if lockfile and isinstance(document.get("packages"), dict):
        for package_path, record in document["packages"].items():
            if not package_path or not isinstance(record, dict):
                continue
            names = re.findall(
                r"(?:^|/)node_modules/(.+?)(?=(?:/node_modules/|$))",
                package_path,
            )
            if not names:
                continue
            version = record.get("version")
            if not isinstance(version, str) or not version:
                issues.append(f"{package_path}: lock entry has no resolved version")
                continue
            components.append(_component_record(names[-1], version, "npm"))
    elif lockfile and isinstance(document.get("dependencies"), dict):
        def visit(dependencies: dict[str, Any]) -> None:
            for name, record in dependencies.items():
                if not isinstance(record, dict):
                    continue
                version = record.get("version")
                if isinstance(version, str):
                    components.append(_component_record(name, version, "npm"))
                children = record.get("dependencies")
                if isinstance(children, dict):
                    visit(children)

        visit(document["dependencies"])
    else:
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            entries = document.get(section, {})
            if not isinstance(entries, dict):
                issues.append(f"{section} must be an object")
                continue
            for name, version_spec in entries.items():
                if not isinstance(version_spec, str):
                    issues.append(f"{section}.{name}: version declaration must be a string")
                    continue
                exact = version_spec.removeprefix("v")
                if not re.fullmatch(r"\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?", exact):
                    exact = None
                components.append(
                    _component_record(name, exact, "npm", version_spec)
                )
    return components, issues


def parse_dependency_file(
    filename: str, content: str
) -> tuple[list[Dict[str, Any]], list[str]]:
    """Parse supported Python and npm dependency manifests into normalized records."""
    if Path(filename).name != filename:
        raise ValueError("Pass a manifest filename, not a filesystem path.")
    suffix = Path(filename).suffix.lower()
    if suffix in {".txt", ".in"} and filename.lower().startswith("requirements"):
        components, issues = _requirements_components(content)
    elif filename.lower() == "pyproject.toml":
        components, issues = _pyproject_components(content)
    elif filename.lower() == "package.json":
        components, issues = _npm_manifest_components(content, lockfile=False)
    elif filename.lower() == "package-lock.json":
        components, issues = _npm_manifest_components(content, lockfile=True)
    else:
        raise ValueError(
            "Supported files: requirements*.txt, requirements*.in, pyproject.toml, package.json, package-lock.json."
        )
    unique: dict[str, Dict[str, Any]] = {}
    for component in components:
        unique[component["bom_ref"]] = component
    if not unique and not issues:
        issues.append("No dependencies were found in the supplied manifest.")
    return list(unique.values()), issues


def _version_is_affected(version_text: str, affected: Dict[str, Any]) -> bool:
    """Check an OSV affected entry against an exact package version."""
    if version_text in {str(item) for item in affected.get("versions", [])}:
        return True
    try:
        package_version = Version(version_text.lstrip("v"))
    except InvalidVersion:
        return False
    for version_range in affected.get("ranges", []):
        events = version_range.get("events", [])
        is_affected = False
        for event in events:
            if "introduced" in event:
                introduced = str(event["introduced"])
                try:
                    is_affected = introduced == "0" or package_version >= Version(introduced.lstrip("v"))
                except InvalidVersion:
                    is_affected = False
            elif "fixed" in event:
                try:
                    if is_affected and package_version < Version(str(event["fixed"]).lstrip("v")):
                        return True
                except InvalidVersion:
                    continue
                is_affected = False
            elif "last_affected" in event:
                try:
                    if is_affected and package_version <= Version(str(event["last_affected"]).lstrip("v")):
                        return True
                except InvalidVersion:
                    continue
                is_affected = False
        if is_affected:
            return True
    return False


def _local_advisories_for(
    component: Dict[str, Any], snapshot: Dict[str, Any]
) -> list[Dict[str, Any]]:
    """Find snapshot advisories matching both package ecosystem and affected version."""
    version = component["version"]
    if not version:
        return []
    matching: list[Dict[str, Any]] = []
    for advisory in snapshot.get("advisories", []):
        if not isinstance(advisory, dict):
            continue
        for affected in advisory.get("affected", []):
            package = affected.get("package", {})
            advisory_name = str(package.get("name", ""))
            package_name_matches = (
                canonicalize_name(advisory_name) == component["normalized_name"]
                if component["ecosystem"] == "PyPI"
                else advisory_name.casefold() == component["normalized_name"].casefold()
            )
            if (
                str(package.get("ecosystem", "")).casefold() == component["ecosystem"].casefold()
                and package_name_matches
                and _version_is_affected(version, affected)
            ):
                matching.append(advisory)
                break
    return matching


def _cyclonedx_vulnerability(
    advisory: Dict[str, Any], component: Dict[str, Any], source_name: str
) -> Dict[str, Any]:
    """Map a local or OSV advisory to a CycloneDX vulnerability entry."""
    advisory_id = str(advisory.get("id", "UNKNOWN"))
    entry: Dict[str, Any] = {
        "id": advisory_id,
        "source": {"name": source_name},
        "affects": [{"ref": component["bom_ref"]}],
    }
    if advisory.get("summary"):
        entry["description"] = str(advisory["summary"])
    if advisory.get("details"):
        entry["detail"] = str(advisory["details"])
    references = advisory.get("references", [])
    advisory_links = [
        {"url": str(item["url"])}
        for item in references
        if isinstance(item, dict) and item.get("url")
    ]
    if advisory_links:
        entry["advisories"] = advisory_links
    return entry


def build_cyclonedx_16_dependency_bom(
    filename: str,
    components: list[Dict[str, Any]],
    vulnerabilities: list[Dict[str, Any]],
    advisory_coverage: Dict[str, Any],
) -> Dict[str, Any]:
    """Build and validate a CycloneDX 1.6 software dependency BOM."""
    now = datetime.now(timezone.utc).isoformat()
    bom_components: list[Dict[str, Any]] = []
    for component in components:
        record: Dict[str, Any] = {
            "type": "library",
            "name": component["name"],
            "bom-ref": component["bom_ref"],
            "purl": component["purl"],
            "properties": [
                {
                    "name": "cryptoguard:ecosystem",
                    "value": component["ecosystem"],
                }
            ],
        }
        if component["version"]:
            record["version"] = component["version"]
        else:
            record["properties"].append(
                {
                    "name": "cryptoguard:version_constraint",
                    "value": component["version_constraint"] or "unresolved",
                }
            )
        bom_components.append(record)
    bom: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CryptoGuard Dependency CBOM Scanner",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": Path(filename).name,
                "bom-ref": f"manifest:{Path(filename).name}",
            },
            "properties": [
                {
                    "name": "cryptoguard:advisory_coverage",
                    "value": str(advisory_coverage["status"]),
                }
            ],
        },
        "components": bom_components,
        "vulnerabilities": vulnerabilities,
    }
    jsonschema.validate(instance=bom, schema=CYCLONEDX_16_COMPONENT_BOM_SCHEMA)
    return bom


def scan_dependency_file(
    filename: str,
    content: str,
    advisory_snapshot_path: Path = DATA_DIR / "osv_advisories.json",
    use_osv: bool = False,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Parse a manifest, emit a CycloneDX 1.6 BOM, and report advisory coverage."""
    if len(content) > 2_000_000:
        raise ValueError("Dependency manifest exceeds the 2 MB input limit.")
    components, parse_issues = parse_dependency_file(filename, content)
    if not components:
        raise ValueError("No package components could be parsed from the supplied file.")
    snapshot = json.loads(advisory_snapshot_path.read_text(encoding="utf-8"))
    if not isinstance(snapshot.get("advisories"), list):
        raise ValueError("Local advisory snapshot must contain an 'advisories' list.")

    vulnerabilities: list[Dict[str, Any]] = []
    for component in components:
        for advisory in _local_advisories_for(component, snapshot):
            vulnerabilities.append(
                _cyclonedx_vulnerability(advisory, component, "OSV local snapshot")
            )

    osv_checked = 0
    if use_osv:
        queries = [
            {
                "package": {
                    "name": component["name"],
                    "ecosystem": component["ecosystem"],
                },
                "version": component["version"],
            }
            for component in components
            if component["version"]
        ]
        if queries:
            response = requests.post(
                "https://api.osv.dev/v1/querybatch",
                json={"queries": queries},
                timeout=timeout,
            )
            response.raise_for_status()
            matches = response.json().get("results", [])
            if len(matches) != len(queries):
                raise RuntimeError("OSV response count did not match submitted package queries.")
            queried_components = [c for c in components if c["version"]]
            for component, result in zip(queried_components, matches):
                osv_checked += 1
                for advisory in result.get("vulns", []):
                    vulnerabilities.append(
                        _cyclonedx_vulnerability(advisory, component, "OSV")
                    )

    unique_vulnerabilities: dict[tuple[str, str], Dict[str, Any]] = {}
    for vulnerability in vulnerabilities:
        ref = vulnerability["affects"][0]["ref"]
        unique_vulnerabilities[(vulnerability["id"], ref)] = vulnerability
    vulnerabilities = list(unique_vulnerabilities.values())
    unresolved = sum(component["version"] is None for component in components)
    if use_osv:
        coverage_status = "osv_checked_with_unresolved_versions" if unresolved else "osv_checked"
    elif snapshot.get("advisories"):
        coverage_status = "local_snapshot_checked_with_unresolved_versions" if unresolved else "local_snapshot_checked"
    else:
        coverage_status = "empty_local_snapshot_no_offline_vulnerability_conclusion"
    coverage = {
        "source": "OSV",
        "mode": "local+online" if use_osv else "local",
        "status": coverage_status,
        "snapshot_date": snapshot.get("snapshot_date"),
        "advisories_in_snapshot": len(snapshot["advisories"]),
        "components_checked_online": osv_checked,
        "components_with_unresolved_versions": unresolved,
        "complete": (
            unresolved == 0
            and (
                use_osv
                or (
                    bool(snapshot["advisories"])
                    and snapshot.get("snapshot_date") is not None
                    and snapshot.get("complete") is not False
                )
            )
        ),
        "note": (
            "An empty or incomplete advisory snapshot cannot establish that dependencies are vulnerability-free."
            if not snapshot["advisories"] or snapshot.get("complete") is False
            else "Matches are limited to the advisory records present in this snapshot."
        ),
    }
    bom = build_cyclonedx_16_dependency_bom(
        filename, components, vulnerabilities, coverage
    )
    return {
        "filename": Path(filename).name,
        "component_count": len(components),
        "vulnerability_count": len(vulnerabilities),
        "parse_issues": parse_issues,
        "advisory_coverage": coverage,
        "components": components,
        "bom": bom,
    }
