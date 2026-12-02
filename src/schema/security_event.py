from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.models import SecurityFinding, ValidationStatus


class SourceModule(str, Enum):
    SENTINEL = "SENTINEL"
    AI_GUARD = "AI_GUARD"
    CODE_LAB = "CODE_LAB"
    FEDERATION = "FEDERATION"
    ANALYTICS = "ANALYTICS"


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class PrivacyClassification(str, Enum):
    LOCAL_RAW = "LOCAL_RAW"
    LOCAL_SENSITIVE_EVIDENCE = "LOCAL_SENSITIVE_EVIDENCE"
    SANITIZED_FEATURE = "SANITIZED_FEATURE"
    AGGREGATABLE_COUNT = "AGGREGATABLE_COUNT"
    SHARED_INTEL = "SHARED_INTEL"
    DECISION = "DECISION"


class SecurityEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: str = "1.0.0"
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    source_module: SourceModule
    organization_scope: str = "org-local"
    event_type: str
    threat_category: str
    severity: SeverityLevel
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_references: List[str] = Field(default_factory=list)
    rule_version: str = "1.0"
    detector_version: str = "1.0"
    validation_status: ValidationStatus = ValidationStatus.CANDIDATE
    privacy_classification: PrivacyClassification = PrivacyClassification.LOCAL_SENSITIVE_EVIDENCE
    recommended_action: str
    retention_policy: str = "local-30d"
    integrity_metadata: Dict[str, Any] = Field(default_factory=dict)


def _map_severity(raw: str) -> SeverityLevel:
    u = raw.upper()
    if u in ("ERROR", "CRITICAL"):
        return SeverityLevel.HIGH
    if u in ("WARNING", "MEDIUM"):
        return SeverityLevel.MEDIUM
    if u in ("LOW", "INFO"):
        return SeverityLevel.LOW
    return SeverityLevel.MEDIUM


def from_code_finding(finding: SecurityFinding, organization_scope: str = "org-local") -> SecurityEvent:
    """Convert a Module C SecurityFinding into a Unified SecurityEvent."""
    conf = 0.95 if finding.validation_status in (ValidationStatus.CONFIRMED, ValidationStatus.FIX_VALIDATED) else 0.50
    if finding.validation_status == ValidationStatus.FALSE_POSITIVE:
        conf = 0.05
    digest = hashlib.sha256(
        json.dumps(finding.model_dump(), sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return SecurityEvent(
        source_module=SourceModule.CODE_LAB,
        organization_scope=organization_scope,
        event_type="code_security_finding",
        threat_category=finding.cwe.split(":")[0].strip(),
        severity=_map_severity(finding.severity),
        confidence=conf,
        evidence_references=[f"{finding.file}:{finding.line}", finding.finding_id],
        rule_version=finding.rule_id,
        detector_version=finding.source_arm,
        validation_status=finding.validation_status,
        privacy_classification=PrivacyClassification.LOCAL_SENSITIVE_EVIDENCE,
        recommended_action=finding.remediation,
        integrity_metadata={"finding_sha256": digest},
    )
