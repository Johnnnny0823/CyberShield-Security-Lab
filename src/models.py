from __future__ import annotations

from enum import Enum
from typing import Optional
from pydantic import BaseModel


class ValidationStatus(str, Enum):
    CANDIDATE = "Candidate"
    NEEDS_REVIEW = "Needs Review"
    CONFIRMED = "Confirmed"
    FALSE_POSITIVE = "False Positive"
    MITIGATED = "Mitigated"
    FIX_VALIDATED = "Fix Validated"


class SecurityFinding(BaseModel):
    finding_id: str
    rule_id: str
    title: str
    cwe: str
    severity: str
    file: str
    line: int
    evidence: str
    security_preconditions: str
    trigger_conditions: str = "See security_preconditions"
    trust_boundary: str = "Untrusted HTTP/File Input -> Application Handler"
    potential_impact: str = "Confidentiality, integrity, or availability impact depending on CWE"
    validation_method: str = "Controlled in-process security probe + regression test"
    validation_status: ValidationStatus = ValidationStatus.CANDIDATE
    security_test_result: str = "Not Run"
    remediation: str
    regression_result: str = "Not Run"
    fix_validation: str = "Not Run"
    anchor: str = ""
    limitations: str
    source_arm: str = "SAST"


class ExperimentMetrics(BaseModel):
    arm: str
    dataset: str
    total_cases: int
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    remediation_correct_rate: Optional[float] = None
    regression_pass_rate: Optional[float] = None
    unlabeled_predictions: int = 0
    elapsed_seconds: float
    notes: str = ""
