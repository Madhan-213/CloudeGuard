"""Finding ORM model."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Finding(Base):
    """Represents one evaluated security check result (PASS/FAIL/UNKNOWN/ERROR/NOT_APPLICABLE)."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )

    service: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    check_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    resource_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    resource_arn: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    resource_name: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    region: Mapped[str] = mapped_column(String(64), default="global", nullable=False, index=True)

    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # PASS | FAIL | UNKNOWN | ERROR | NOT_APPLICABLE
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False, index=True)
    risk_factors: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    exposure_type: Mapped[str] = mapped_column(String(64), default="internal", nullable=False)
    confidence: Mapped[str] = mapped_column(String(32), default="confirmed", nullable=False)  # confirmed | potential | limited

    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    business_impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    compliance_refs: Mapped[list] = mapped_column(JSON, default=list, nullable=False)

    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="Open", nullable=False, index=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    scan = relationship("Scan", back_populates="findings")
