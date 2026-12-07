"""SQLAlchemy ORM models for CryptoGuard Audit."""

from datetime import datetime
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.database import Base


class Exchange(Base):
    __tablename__ = "exchanges"

    id = Column(Integer, primary_key=True, index=True)
    slug = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(128), unique=True, nullable=False)
    legal_entity = Column(String(256), nullable=False)
    domain = Column(String(128), nullable=False)
    api_host = Column(String(128), nullable=False)
    fiu_ind_registered = Column(Boolean, default=True)
    bwa_srb_member = Column(Boolean, default=False)
    claims_force_majeure = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    criterion_scores = relationship(
        "ExchangeCriterionScore", back_populates="exchange", cascade="all, delete-orphan"
    )
    incidents = relationship(
        "Incident", back_populates="exchange", cascade="all, delete-orphan"
    )
    cbom_scans = relationship(
        "CBOMScan", back_populates="exchange", cascade="all, delete-orphan"
    )
    zkp_attestations = relationship(
        "ZKPAttestation", back_populates="exchange", cascade="all, delete-orphan"
    )
    policy_runs = relationship(
        "PolicyAnalysisRun", back_populates="exchange", cascade="all, delete-orphan"
    )


class Criterion(Base):
    __tablename__ = "criteria"

    id = Column(String(16), primary_key=True)  # ORD-01 .. ORD-85
    pillar = Column(String(64), nullable=False, index=True)
    sub_category = Column(String(128), nullable=False)
    criterion_name = Column(String(256), nullable=False)
    mica_dora_ref = Column(String(128), nullable=False)
    requirement_type = Column(String(32), nullable=False)  # Statutory_53 / Practice_32
    polarity = Column(String(16), nullable=False)  # Positive / Adverse
    indian_regulatory_mapping = Column(Text, nullable=False)


class ExchangeCriterionScore(Base):
    __tablename__ = "exchange_criterion_scores"
    __table_args__ = (UniqueConstraint("exchange_id", "criterion_id", name="uq_ex_crit"),)

    id = Column(Integer, primary_key=True, index=True)
    exchange_id = Column(Integer, ForeignKey("exchanges.id"), nullable=False)
    criterion_id = Column(String(16), ForeignKey("criteria.id"), nullable=False)
    aligned = Column(Integer, nullable=False)  # 1 or 0
    symbol = Column(String(8), nullable=False)  # ✓, (✓), (✗), ✗
    evidence_excerpt = Column(Text, default="")

    exchange = relationship("Exchange", back_populates="criterion_scores")
    criterion = relationship("Criterion")


class BCMSControl(Base):
    __tablename__ = "bcms_controls"

    id = Column(String(16), primary_key=True)  # BCMS-01 .. BCMS-25
    domain = Column(String(128), nullable=False)
    description = Column(String(256), nullable=False)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String(32), unique=True, nullable=False, index=True)
    exchange_id = Column(Integer, ForeignKey("exchanges.id"), nullable=False, index=True)
    date = Column(String(16), nullable=False)  # YYYY-MM-DD
    category = Column(String(128), nullable=False)
    loss_usd_est = Column(Float, default=0.0)
    disruption_hours = Column(Float, default=0.0)
    primary_vector = Column(Text, nullable=False)
    secondary_enabling_factors = Column(Text, default="")
    disclosure_behavior = Column(Text, default="")
    sources_json = Column(Text, nullable=False)  # JSON list of >=2 independent URLs/citations
    onchain_evidence_ref = Column(String(256), default="")
    p1_ded = Column(Float, default=0.0)
    p2_ded = Column(Float, default=0.0)
    p3_ded = Column(Float, default=0.0)
    p4_ded = Column(Float, default=0.0)
    verified = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    exchange = relationship("Exchange", back_populates="incidents")
    bcms_mappings = relationship(
        "IncidentBCMSMap", back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentBCMSMap(Base):
    __tablename__ = "incident_bcms_map"
    __table_args__ = (UniqueConstraint("incident_id", "bcms_id", name="uq_inc_bcms"),)

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    bcms_id = Column(String(16), ForeignKey("bcms_controls.id"), nullable=False)
    relevance = Column(String(4), nullable=False)  # P (Primary) or S (Secondary)

    incident = relationship("Incident", back_populates="bcms_mappings")
    control = relationship("BCMSControl")


class CBOMScan(Base):
    __tablename__ = "cbom_scans"

    id = Column(Integer, primary_key=True, index=True)
    exchange_id = Column(Integer, ForeignKey("exchanges.id"), nullable=True, index=True)
    hostname = Column(String(256), nullable=False)
    scan_mode = Column(String(32), default="live")  # live / simulated_fallback / baseline
    tls_version = Column(String(32), nullable=False)
    cipher_suite = Column(String(128), nullable=False)
    key_exchange = Column(String(128), default="ECDHE")
    cert_algorithm = Column(String(64), nullable=False)
    cert_key_bits = Column(Integer, default=2048)
    quantum_vulnerable = Column(Boolean, default=True)
    tls_deprecated = Column(Boolean, default=False)
    sunset_status = Column(String(64), default="WARN_QUANTUM_VULNERABLE")
    safe_harbor_revoked = Column(Boolean, default=False)
    hsts_enabled = Column(Boolean, default=False)
    csp_enabled = Column(Boolean, default=False)
    tech_crypto_score = Column(Float, default=0.0)
    cbom_json = Column(Text, nullable=False)  # CycloneDX 1.6 JSON
    scanned_at = Column(DateTime, default=datetime.utcnow)

    exchange = relationship("Exchange", back_populates="cbom_scans")


class ZKPAttestation(Base):
    __tablename__ = "zkp_attestations"

    id = Column(Integer, primary_key=True, index=True)
    exchange_id = Column(Integer, ForeignKey("exchanges.id"), nullable=False, index=True)
    agent_id = Column(String(64), nullable=False)
    scenario_label = Column(String(128), default="custom")
    verified = Column(Boolean, nullable=False)
    all_constraints_passed = Column(Boolean, nullable=False)
    internal_cbom_signature = Column(String(128), nullable=False)
    commitment_bundle_json = Column(Text, nullable=False)
    proof_bundle_json = Column(Text, nullable=False)
    constraint_results_json = Column(Text, nullable=False)
    grounded_score_delta = Column(Float, default=0.0)
    created_at = Column(DateTime, default=datetime.utcnow)

    exchange = relationship("Exchange", back_populates="zkp_attestations")


class PolicyAnalysisRun(Base):
    __tablename__ = "policy_analysis_runs"

    id = Column(Integer, primary_key=True, index=True)
    exchange_id = Column(Integer, ForeignKey("exchanges.id"), nullable=True, index=True)
    source_label = Column(String(256), nullable=False)
    s_comp = Column(Float, nullable=False)
    p1_score = Column(Float, nullable=False)
    p2_score = Column(Float, nullable=False)
    p3_score = Column(Float, nullable=False)
    p4_score = Column(Float, nullable=False)
    red_flags_json = Column(Text, nullable=False)
    criteria_results_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    exchange = relationship("Exchange", back_populates="policy_runs")
