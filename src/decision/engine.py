from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import List

from pydantic import BaseModel

from src.models import ValidationStatus
from src.schema.security_event import PrivacyClassification, SecurityEvent, SeverityLevel


class PolicyAction(str, Enum):
    ALLOW_LOG = "ALLOW_LOG"
    WARN_AND_REVIEW = "WARN_AND_REVIEW"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    BLOCK_LOCAL = "BLOCK_LOCAL"
    DISMISS_FALSE_POSITIVE = "DISMISS_FALSE_POSITIVE"
    CLOSE_FIX_VALIDATED = "CLOSE_FIX_VALIDATED"


class DecisionRecord(BaseModel):
    event_id: str
    validation_status: ValidationStatus
    risk_score: int
    policy_action: PolicyAction
    rationale: str
    requires_human_review: bool
    audit_hash: str
    prev_hash: str


class UnifiedDecisionEngine:
    """Implements: Detection -> Evidence -> Validation -> Risk -> Policy -> Enforcement -> Audit."""

    def __init__(self) -> None:
        self.audit_chain: List[DecisionRecord] = []
        self._last_hash = "0" * 64

    def evaluate(self, event: SecurityEvent, allow_auto_block: bool = False) -> DecisionRecord:
        # 1. Evidence & Validation gate: uncertain AI/SAST findings NEVER auto-block
        if event.validation_status == ValidationStatus.FALSE_POSITIVE:
            action = PolicyAction.DISMISS_FALSE_POSITIVE
            risk = 0
            human = False
            rationale = "Evidence validation disproved vulnerability (False Positive)."
        elif event.validation_status in (ValidationStatus.FIX_VALIDATED, ValidationStatus.MITIGATED):
            action = PolicyAction.CLOSE_FIX_VALIDATED
            risk = 10
            human = False
            rationale = "Remediation and regression checks passed."
        elif event.validation_status in (ValidationStatus.CANDIDATE, ValidationStatus.NEEDS_REVIEW):
            action = PolicyAction.WARN_AND_REVIEW
            risk = 45 if event.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH) else 30
            human = True
            rationale = (
                "Unvalidated Candidate/Needs Review finding cannot trigger auto-block; "
                "requires independent validation or human review."
            )
        else:
            # CONFIRMED with evidence
            if not event.evidence_references:
                action = PolicyAction.WARN_AND_REVIEW
                risk = 50
                human = True
                rationale = "Confirmed status lacks evidence_references; downgraded to human review."
            elif event.organization_scope == "single-org-unverified":
                action = PolicyAction.REQUIRE_HUMAN_APPROVAL
                risk = 65
                human = True
                rationale = "Single-organization unverified intel cannot trigger global blocking."
            elif event.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH):
                risk = 85 if event.severity == SeverityLevel.HIGH else 95
                if allow_auto_block and event.privacy_classification != PrivacyClassification.LOCAL_RAW:
                    action = PolicyAction.BLOCK_LOCAL
                    human = True
                    rationale = "High-severity confirmed finding with evidence; local block + audit."
                else:
                    action = PolicyAction.REQUIRE_HUMAN_APPROVAL
                    human = True
                    rationale = "High-severity confirmed finding requires explicit human authorization."
            else:
                action = PolicyAction.WARN_AND_REVIEW
                risk = 55
                human = True
                rationale = "Confirmed medium/low finding queued for remediation."

        payload = f"{self._last_hash}:{event.event_id}:{action.value}:{risk}"
        audit_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        rec = DecisionRecord(
            event_id=event.event_id,
            validation_status=event.validation_status,
            risk_score=risk,
            policy_action=action,
            rationale=rationale,
            requires_human_review=human,
            audit_hash=audit_hash,
            prev_hash=self._last_hash,
        )
        self._last_hash = audit_hash
        self.audit_chain.append(rec)
        return rec
