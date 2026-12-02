from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.analyzer.semgrep_runner import run_semgrep
from src.elf_analyzer.analyzer import analyze_elf_readonly
from src.experiments.run_experiment import run_controlled_experiment
from src.federation_bridge.verify_federation import run_federation_experiment
from src.memory_lab.asan_runner import run_asan_case
from src.validator.web_validator import validate_findings

LAB_ROOT = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="cybersc-lab",
        description="CyberShield Code Security Lab — Research Prototype CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_web = sub.add_parser("analyze-web", help="Run Semgrep static analysis on a target")
    p_web.add_argument("target", type=Path)

    p_val = sub.add_parser("validate-web", help="Semgrep + route-driven validation of a trusted lab dataset")
    p_val.add_argument("dataset_dir", type=Path, help="e.g. targets/dev_fastapi (must contain manifest.json)")

    p_elf = sub.add_parser("analyze-elf", help="Read-only ELF static analysis")
    p_elf.add_argument("elf_file", type=Path)

    p_asan = sub.add_parser("run-asan-lab", help="Run ASan memory safety lab case")
    p_asan.add_argument("c_file", type=Path)

    sub.add_parser("run-experiment", help="Run the 5-arm comparison on both development datasets")
    sub.add_parser("verify-federation", help="Verify CyberShield Secret Sharing & run federation experiment")

    args = parser.parse_args()

    if args.command == "analyze-web":
        findings = run_semgrep(args.target, LAB_ROOT / "rules" / "python_web_security.yaml", LAB_ROOT)
        print(json.dumps([f.model_dump() for f in findings], indent=2, ensure_ascii=False))

    elif args.command == "validate-web":
        findings = run_semgrep(args.dataset_dir, LAB_ROOT / "rules" / "python_web_security.yaml", LAB_ROOT)
        validated = validate_findings(findings, args.dataset_dir)
        print(json.dumps([f.model_dump() for f in validated], indent=2, ensure_ascii=False))

    elif args.command == "analyze-elf":
        res = analyze_elf_readonly(args.elf_file)
        print(json.dumps(res, indent=2, ensure_ascii=False))

    elif args.command == "run-asan-lab":
        res = run_asan_case(args.c_file, LAB_ROOT / "labs" / "memory_safety")
        print(json.dumps(res, indent=2, ensure_ascii=False))

    elif args.command == "run-experiment":
        res = run_controlled_experiment(LAB_ROOT)
        print(json.dumps(res, indent=2, ensure_ascii=False))

    elif args.command == "verify-federation":
        res = run_federation_experiment()
        print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
