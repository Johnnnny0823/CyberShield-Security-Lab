from __future__ import annotations

from pathlib import Path
import pytest

from src.analyzer.llm_analyzer import run_llm_analysis
from src.analyzer.semgrep_runner import validate_scan_target
from src.elf_analyzer.analyzer import analyze_elf_readonly
from src.memory_lab.asan_runner import run_asan_case
from src.models import SecurityFinding, ValidationStatus
from src.validator.web_validator import validate_findings

LAB_ROOT = Path(__file__).resolve().parent.parent


def test_execution_layer_blocks_path_traversal():
    outside = LAB_ROOT.parent / "CyberSC" / "README.md"
    with pytest.raises(ValueError, match="outside allowed root"):
        validate_scan_target(outside, LAB_ROOT)


def test_execution_layer_blocks_external_llm_url():
    with pytest.raises(ValueError, match="external LLM URLs are forbidden"):
        run_llm_analysis(
            LAB_ROOT / "targets" / "dev_set" / "vuln_fastapi_app.py",
            LAB_ROOT,
            local_ollama_url="https://api.openai.com/v1",
        )


def test_web_validator_confirms_vulns_and_regression():
    vuln_file = LAB_ROOT / "targets" / "dev_set" / "vuln_fastapi_app.py"
    patched_file = LAB_ROOT / "targets" / "dev_set" / "patched_fastapi_app.py"
    raw = run_llm_analysis(vuln_file, LAB_ROOT)
    assert all(f.validation_status != ValidationStatus.CONFIRMED for f in raw)

    validated = validate_findings(raw, vuln_file, patched_file, framework="fastapi")
    confirmed_cwes = {f.cwe.split(":")[0] for f in validated if f.validation_status == ValidationStatus.CONFIRMED}
    assert {"CWE-306", "CWE-862", "CWE-89", "CWE-352", "CWE-942", "CWE-644", "CWE-22", "CWE-798"}.issubset(confirmed_cwes)
    assert all(f.regression_result == "PASS" for f in validated if f.validation_status == ValidationStatus.CONFIRMED)


def test_elf_analyzer_unhardened_vs_hardened():
    unhardened = analyze_elf_readonly(LAB_ROOT / "labs" / "elf" / "sample_unhardened.elf")
    hardened = analyze_elf_readonly(LAB_ROOT / "labs" / "elf" / "sample_hardened.elf")

    assert unhardened["security_hardening"]["nx"] is False
    assert unhardened["security_hardening"]["pie"] is False
    assert unhardened["security_hardening"]["stack_canary"] is False
    assert "strcpy" in unhardened["symbols"]["dangerous_imports"]

    assert hardened["security_hardening"]["nx"] is True
    assert hardened["security_hardening"]["pie"] is True
    assert hardened["security_hardening"]["relro"] == "Full"
    assert hardened["security_hardening"]["stack_canary"] is True


def test_asan_memory_safety_lab():
    lab_dir = LAB_ROOT / "labs" / "memory_safety"
    oob_vuln = run_asan_case(lab_dir / "oob_write.c", lab_dir)
    oob_fixed = run_asan_case(lab_dir / "oob_write_fixed.c", lab_dir)
    uaf_vuln = run_asan_case(lab_dir / "uaf.c", lab_dir)
    uaf_fixed = run_asan_case(lab_dir / "uaf_fixed.c", lab_dir)

    assert oob_vuln["asan_detected"] is True
    assert "heap-buffer-overflow" in (oob_vuln["asan_error"] or "")
    assert oob_fixed["asan_detected"] is False and oob_fixed["exit_code"] == 0

    assert uaf_vuln["asan_detected"] is True
    assert "heap-use-after-free" in (uaf_vuln["asan_error"] or "")
    assert uaf_fixed["asan_detected"] is False and uaf_fixed["exit_code"] == 0


def test_unified_event_and_decision_engine():
    from src.decision.engine import PolicyAction, UnifiedDecisionEngine
    from src.schema.security_event import from_code_finding

    engine = UnifiedDecisionEngine()

    cand = SecurityFinding(
        finding_id="F-1",
        rule_id="r1",
        title="Candidate SQLi",
        cwe="CWE-89",
        severity="ERROR",
        file="app.py",
        line=10,
        evidence="cursor.execute(f'...')",
        security_preconditions="Static match",
        validation_status=ValidationStatus.CANDIDATE,
        remediation="Use parameterized query",
        limitations="Static only",
    )
    ev_cand = from_code_finding(cand)
    dec_cand = engine.evaluate(ev_cand, allow_auto_block=True)
    # Candidate must NEVER auto-block even if allow_auto_block=True
    assert dec_cand.policy_action == PolicyAction.WARN_AND_REVIEW
    assert dec_cand.requires_human_review is True

    conf = cand.model_copy(update={"validation_status": ValidationStatus.CONFIRMED})
    ev_conf = from_code_finding(conf, organization_scope="single-org-unverified")
    dec_conf = engine.evaluate(ev_conf, allow_auto_block=True)
    assert dec_conf.policy_action == PolicyAction.REQUIRE_HUMAN_APPROVAL
    assert dec_conf.prev_hash == dec_cand.audit_hash


def test_federation_bridge_secret_sharing():
    from src.federation_bridge.verify_federation import run_federation_experiment

    res = run_federation_experiment()
    pv = res["protocol_verification"]
    assert pv["exact_match"] is True
    assert pv["replay_blocked"] is True
    assert pv["out_of_range_blocked"] is True
    assert pv["dropout_fails_closed"] is True
    assert res["arm_b_equals_arm_c"] is True
