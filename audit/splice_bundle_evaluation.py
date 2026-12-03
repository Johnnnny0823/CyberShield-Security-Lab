"""Documentation correction: replace ONLY studies.evaluation in results/integration_bundle.json.

A full scripts/build_bundle.py rebuild would re-measure the federation round (timing and byte counts vary between
runs) and re-stamp the STIX objects, which would change recorded evidence. This script keeps every event and every
other study byte-for-byte, and swaps in the corrected evaluation text from build_bundle.evaluation_section().
"""
import json
import subprocess
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "scripts"))
sys.path.insert(0, str(LAB))
from build_bundle import evaluation_section  # noqa: E402

p = LAB / "results" / "integration_bundle.json"
# Base commit b24334f is the pre-rewrite a3665b5 (see docs/HISTORY_REWRITE_NOTE.md).
committed = subprocess.run(["git", "-c", f"safe.directory={LAB.as_posix()}", "-C", str(LAB), "show",
                            "b24334f:results/integration_bundle.json"], capture_output=True, text=True,
                           encoding="utf-8", check=True).stdout
bundle = json.loads(committed)
bundle["studies"]["evaluation"] = evaluation_section()
bundle["evaluation_text_corrected"] = ("2026-12-03 final evidence audit: evaluation notes corrected (unlabeled-report "
                                       "disclosure, Freeze Exception, AI-only label review). Events and all other "
                                       "studies unchanged from commit " + bundle["generated_from_commit"] + ".")
p.write_text(json.dumps(bundle, indent=1), encoding="utf-8")
print("evaluation replaced; negative items:", len(bundle["studies"]["evaluation"]["negative"]))
