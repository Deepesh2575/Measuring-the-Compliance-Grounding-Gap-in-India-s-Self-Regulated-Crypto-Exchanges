"""Pydantic schemas for request validation and API responses."""

import ipaddress
import re
from datetime import date as Date
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator


class TCAnalyzeRequest(BaseModel):
    exchange_slug: Optional[str] = Field(
        default=None, description="Optional exchange slug to associate the analysis run"
    )
    source_label: str = Field(default="Custom Policy Document", max_length=300)
    text: Optional[str] = Field(
        default=None,
        max_length=1_000_000,
        description="Raw Terms & Conditions or security policy text",
    )
    url: Optional[str] = Field(
        default=None, max_length=2048, description="Public URL to fetch and analyze"
    )
    persist: bool = Field(default=False, description="Persist run to SQLite audit history")


class CBOMScanRequest(BaseModel):
    hostname: str = Field(
        ...,
        min_length=1,
        max_length=253,
        description="Public domain or API hostname, e.g. api.coindcx.com",
    )
    exchange_slug: Optional[str] = Field(default=None)
    port: int = Field(default=443, ge=1, le=65535)
    allow_simulated_fallback: bool = Field(
        default=False,
        description="Explicitly allow labelled offline telemetry in development/test workflows",
    )

    @field_validator("hostname")
    @classmethod
    def validate_public_hostname(cls, value: str) -> str:
        host = value.strip().rstrip(".")
        if "://" in host or "/" in host or "@" in host or not host:
            raise ValueError("Provide a hostname only; URLs, paths, and credentials are not accepted.")
        if host.casefold() == "localhost" or host.casefold().endswith(
            (".localhost", ".local", ".internal")
        ):
            raise ValueError("Hostname must be publicly routable.")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            labels = host.split(".")
            if len(labels) < 2 or any(
                not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in labels
            ):
                raise ValueError("Hostname is not a valid public DNS name.")
        else:
            if not address.is_global:
                raise ValueError("Hostname must be publicly routable.")
        return host.lower()


class DependencyCBOMRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=128)
    content: str = Field(..., min_length=1, max_length=2_000_000)
    use_osv: bool = Field(
        default=False,
        description="Query OSV online; disabled by default so scans work offline.",
    )

    @field_validator("filename")
    @classmethod
    def validate_manifest_filename(cls, value: str) -> str:
        if value != value.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]:
            raise ValueError("Pass a manifest filename, not a path.")
        lowered = value.lower()
        if not (
            (lowered.startswith("requirements") and lowered.endswith((".txt", ".in")))
            or lowered in {"pyproject.toml", "package.json", "package-lock.json"}
        ):
            raise ValueError("Unsupported dependency manifest filename.")
        return value


class IncidentCreateRequest(BaseModel):
    exchange_slug: str = Field(..., min_length=1, max_length=100)
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    category: str = Field(..., min_length=1, max_length=200)
    loss_usd_est: float = Field(default=0.0, ge=0.0)
    disruption_hours: float = Field(default=0.0, ge=0.0)
    primary_vector: str = Field(..., min_length=1, max_length=2000)
    secondary_enabling_factors: str = Field(default="", max_length=4000)
    disclosure_behavior: str = Field(default="", max_length=4000)
    source_urls: List[str] = Field(..., min_length=2, max_length=20)
    onchain_evidence_ref: str = Field(default="", max_length=2000)
    bcms_primary: List[str] = Field(default_factory=list, max_length=25)
    bcms_secondary: List[str] = Field(default_factory=list, max_length=25)
    p1_ded: float = Field(default=0.0, ge=0.0, le=100.0)
    p2_ded: float = Field(default=0.0, ge=0.0, le=100.0)
    p3_ded: float = Field(default=0.0, ge=0.0, le=100.0)
    p4_ded: float = Field(default=0.0, ge=0.0, le=100.0)

    @field_validator("date")
    @classmethod
    def validate_calendar_date(cls, value: str) -> str:
        Date.fromisoformat(value)
        return value

    @field_validator("source_urls")
    @classmethod
    def check_independent_sources(cls, urls: List[str]) -> List[str]:
        cleaned = [u.strip() for u in urls if u and u.strip()]
        if len(cleaned) < 2:
            raise ValueError("Incident verification requires >= 2 independent source URLs.")
        domains: set[str] = set()
        for u in cleaned:
            parsed = urlsplit(u)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username
                or parsed.password
            ):
                raise ValueError("Incident sources must be valid HTTP(S) URLs.")
            try:
                parsed.port
            except ValueError as exc:
                raise ValueError("Incident source URL contains an invalid port.") from exc
            host = parsed.hostname.casefold().rstrip(".")
            if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
                raise ValueError("Incident sources must use public hostnames.")
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                if "." not in host:
                    raise ValueError("Incident source URL must use a public hostname.")
            else:
                if not address.is_global:
                    raise ValueError("Incident sources must use public IP addresses.")
            domains.add(host)
        if len(domains) < 2:
            raise ValueError(
                "Source URLs must originate from at least 2 independent domains."
            )
        return cleaned

    @field_validator("p1_ded", "p2_ded", "p3_ded", "p4_ded")
    @classmethod
    def validate_five_point_deduction(cls, value: float) -> float:
        if value % 5 != 0:
            raise ValueError("Incident deductions must be multiples of five.")
        return value


class ZKPSimulateRequest(BaseModel):
    exchange_slug: str = Field(default="coindcx", min_length=1, max_length=100)
    scenario_label: str = Field(default="custom", max_length=200)
    max_key_age_days: int = Field(default=95, ge=0, le=5000)
    deposit_sweep_active: bool = True
    cold_storage_pct: float = Field(default=94.5, ge=0.0, le=100.0)
    saas_pii_tokenized: bool = True
    ebpf_tls13_enforced: bool = True
    tamper_proof: bool = Field(
        default=False,
        description="Simulate an invalid/forged ZKP proof to test verifier rejection",
    )


class ZKPVerifyRequest(BaseModel):
    exchange_slug: str = Field(..., min_length=1, max_length=100)
    agent_id: str = Field(..., min_length=1, max_length=200)
    scenario_label: str = Field(default="custom", max_length=200)
    internal_cbom: Dict[str, Any]
    internal_cbom_signature: str = Field(..., min_length=1, max_length=2048)
    commitments: Dict[str, Any]
    proofs: Dict[str, Any]
    persist: bool = True
