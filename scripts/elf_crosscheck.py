"""Build labs/elf/v2/target.c with several hardening settings (WSL gcc) and compare analyze_elf_v2
against readelf/objdump field by field. Writes results/elf_crosscheck.json.

The binaries are built and READ; none is executed.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from src.analyzer.semgrep_runner import win_to_wsl_path  # noqa: E402
from src.elf_analyzer.v2 import analyze_elf_v2  # noqa: E402

SRC = LAB / "labs" / "elf" / "v2" / "target.c"
OUT = LAB / "labs" / "elf" / "v2" / "build"
VARIANTS = {
    "default": "-O0",
    "no_pie": "-O0 -no-pie",
    "execstack": "-O0 -z execstack",
    "no_canary": "-O0 -fno-stack-protector",
    "no_relro": "-O0 -Wl,-z,norelro",
    "full_relro_fortify": "-O2 -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now",
    "static": "-O0 -static",
}


def wsl(cmd: str) -> str:
    p = subprocess.run(["wsl", "-d", "Ubuntu", "--", "bash", "-c", cmd], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=120)
    if p.returncode != 0:
        raise RuntimeError(p.stderr)
    return p.stdout


def reference(binary: str) -> dict:
    h = wsl(f"readelf -hW '{binary}'")
    l = wsl(f"readelf -lW '{binary}'")
    d = wsl(f"readelf -dW '{binary}' || true")
    s = wsl(f"readelf --dyn-syms -sW '{binary}'")
    typ = re.search(r"Type:\s+(\w+)", h).group(1)
    stack_line = next((x for x in l.splitlines() if "GNU_STACK" in x), None)
    stack_flags = stack_line.split()[-2] if stack_line else None  # e.g. 'RW' or 'RWE' (column before Align)
    flags1 = re.search(r"FLAGS_1\)\s+Flags:(.*)", d)
    imports = set()
    for line in s.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] == "UND":
            imports.add(parts[7].split("@")[0])
    entry = re.search(r"Entry point address:\s+(0x[0-9a-f]+)", h).group(1)
    e = int(entry, 16)
    dis = wsl(f"objdump -d -M intel --start-address={e} --stop-address={e + 48} '{binary}'")
    mnem = [m.group(1) for m in re.finditer(r"^\s+[0-9a-f]+:\s+(?:[0-9a-f]{2} )+\s+(\S+)", dis, re.M)]
    return {
        "type": "ET_" + typ, "machine_x86_64": "X86-64" in h or "X86_64" in h, "entry": entry,
        "sections": int(re.search(r"Number of section headers:\s+(\d+)", h).group(1)),
        "segments": int(re.search(r"Number of program headers:\s+(\d+)", h).group(1)),
        "nx": stack_flags is not None and "E" not in stack_flags,
        "relro": ("Full" if "GNU_RELRO" in l and ("BIND_NOW" in d or (flags1 and "NOW" in flags1.group(1)))
                  else "Partial" if "GNU_RELRO" in l else "None"),
        "pie": typ == "DYN" and ("interpreter" in l or (flags1 is not None and "PIE" in flags1.group(1))),
        "canary": "__stack_chk_fail" in imports or "__stack_chk_fail" in wsl(f"readelf -sW '{binary}'"),
        "fortify": sorted(i for i in imports if i.endswith("_chk") and i != "__stack_chk_fail"),
        "imports": sorted(imports),
        "entry_mnemonics": mnem[:8],
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    src, out = win_to_wsl_path(SRC), win_to_wsl_path(OUT)
    rows, mismatches = [], 0
    for name, flags in VARIANTS.items():
        b = f"{out}/{name}"
        wsl(f"gcc {flags} '{src}' -o '{b}'")
        ours = analyze_elf_v2(OUT / name)
        ref = reference(b)
        mine = {
            "type": ours["header"]["type"], "machine_x86_64": ours["header"]["machine"] == "EM_X86_64",
            "entry": ours["header"]["entry"], "sections": ours["header"]["sections"],
            "segments": ours["header"]["segments"], **{k: ours["protections"][k] for k in
                                                       ("nx", "relro", "pie", "canary", "fortify")},
            "imports": [i for i in ours["imports"] if not ours["statically_linked"]],
            "entry_mnemonics": [x["mnemonic"] for x in ours["disassembly"]["entry"]][:8],
        }
        if ours["statically_linked"]:
            ref["imports"] = []
            ref["fortify"] = None  # undeterminable from symbols for a static binary (see analyzer)
        diff = {k: {"ours": mine[k], "readelf/objdump": ref[k]} for k in ref if mine.get(k) != ref[k]}
        mismatches += len(diff)
        rows.append({"variant": name, "flags": flags, "ours": mine, "mismatches": diff,
                     "main_disasm_insns": len(ours["disassembly"].get("main", [])),
                     "strings_sample": [s for s in ours["strings"].get(".rodata", []) if "cybersc" in s][:3]})
        print(f"{name:20} nx={mine['nx']!s:5} pie={mine['pie']!s:5} relro={mine['relro']:7} canary={mine['canary']!s:5} "
              f"fortify={mine['fortify']} mismatches={list(diff)}")
    (LAB / "results" / "elf_crosscheck.json").write_text(json.dumps(
        {"total_field_mismatches": mismatches, "rows": rows}, indent=2), encoding="utf-8")
    print("total field mismatches:", mismatches)


if __name__ == "__main__":
    main()
