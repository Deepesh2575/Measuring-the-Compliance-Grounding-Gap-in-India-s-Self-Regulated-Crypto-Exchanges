"""Pydantic schemas for request validation and API responses."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class TCAnalyzeRequest(BaseModel):
    exchange_slug: Optional[str] = Field(
        default=None, description="Optional exchange slug to associate the analysis run"
    )
    source_label: str = Field(default="Custom Policy Document")
    text: Optional[str] = Field(default=None, description="Raw Terms & Conditions or security policy text")
    url: Optional[str] = Field(default=None, description="Public URL to fetch and analyze")
    persist: bool = Field(default=False, description="Persist run to SQLite audit history")


class CBOMScanRequest(BaseModel):
    hostname: str = Field(..., description="Domain or API hostname, e.g. api.coindcx.com")
    exchange_slug: Optional[str] = Field(default=None)
    port: int = Field(default=443, ge=1, le=65535)
    allow_simulated_fallback: bool = Field(
        default=True,
        description="Fallback to deterministic offline TLS telemetry if live socket is unreachable",
    )


class IncidentCreateRequest(BaseModel):
    exchange_slug: str
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    category: str
    loss_usd_est: float = Field(default=0.0, ge=0.0)
    disruption_hours: float = Field(default=0.0, ge=0.0)
    primary_vector: str
    secondary_enabling_factors: str = ""
    disclosure_behavior: str = ""
    source_urls: List[str] = Field(..., min_length=2)
    onchain_evidence_ref: str = ""
    bcms_primary: List[str] = Field(default_factory=list)
    bcms_secondary: List[str] = Field(default_factory=list)
    p1_ded: float = Field(default=0.0, ge=0.0, le=100.0)
    p2_ded: float = Field(default=0.0, ge=0.0, le=100.0)
    p3_ded: float = Field(default=0.0, ge=0.0, le=100.0)
    p4_ded: float = Field(default=0.0, ge=0.0, le=100.0)

    @field_validator("source_urls")
    @classmethod
    def check_independent_sources(cls, urls: List[str]) -> List[str]:
        cleaned = [u.strip() for u in urls if u and u.strip()]
        if len(cleaned) < 2:
            raise ValueError("Incident verification requires >= 2 independent source URLs.")
        domains = set()
        for u in cleaned:
            host = u.lower().replace("https://", "").replace("http://", "").split("/")[0]
            if host:
                domains.add(host)
        if len(domains) < 2:
            raise ValueError(
                "Source URLs must originate from at least 2 independent domains."
            )
        return cleaned


class ZKPSimulateRequest(BaseModel):
    exchange_slug: str = "coindcx"
    scenario_label: str = "custom"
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
    exchange_slug: str
    agent_id: str
    scenario_label: str = "custom"
    internal_cbom: Dict[str, Any]
    internal_cbom_signature: str
    commitments: Dict[str, Any]
    proofs: Dict[str, Any]
    persist: bool = True
