"""ELF analyzer V2 (read-only; the binary is never executed).

Adds to V1: architecture-aware Capstone disassembly of the entry point and of named functions,
printable strings with their section, the import list (undefined dynamic symbols), FORTIFY
detection (*_chk imports), and a stricter PIE test (ET_DYN *and* an interpreter or DF_1_PIE, so a
plain shared library is not called a PIE executable). readelf/objdump are used only as an external
reference in scripts/elf_crosscheck.py.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import capstone
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

DANGEROUS = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "system", "popen", "scanf", "memcpy"}
_ARCH = {
    "EM_X86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
    "EM_386": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
    "EM_AARCH64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
    "EM_ARM": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
}


def _strings(data: bytes, min_len: int = 4, limit: int = 200) -> List[str]:
    return [m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)][:limit]


def _vaddr_to_offset(elf: ELFFile, vaddr: int) -> Optional[int]:
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= vaddr < seg["p_vaddr"] + seg["p_filesz"]:
            return vaddr - seg["p_vaddr"] + seg["p_offset"]
    return None


def disassemble(elf: ELFFile, raw: bytes, vaddr: int, max_bytes: int = 256, max_insn: int = 40) -> List[Dict[str, str]]:
    arch = _ARCH.get(elf.header["e_machine"])
    off = _vaddr_to_offset(elf, vaddr)
    if arch is None or off is None:
        return []
    md = capstone.Cs(*arch)
    out = []
    for ins in md.disasm(raw[off:off + max_bytes], vaddr):
        out.append({"addr": hex(ins.address), "mnemonic": ins.mnemonic, "op_str": ins.op_str})
        if len(out) >= max_insn or ins.mnemonic in ("ret", "hlt"):
            break
    return out


def analyze_elf_v2(path: Path, functions=("main",)) -> Dict[str, Any]:
    raw = path.read_bytes()
    if raw[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    from io import BytesIO

    elf = ELFFile(BytesIO(raw))
    h = elf.header
    segs, flags = [], {"gnu_stack_x": None, "relro": False, "interp": None}
    for s in elf.iter_segments():
        segs.append({"type": s["p_type"], "vaddr": hex(s["p_vaddr"]), "memsz": s["p_memsz"],
                     "flags": "".join(c for c, b in (("R", 4), ("W", 2), ("X", 1)) if s["p_flags"] & b)})
        if s["p_type"] == "PT_GNU_STACK":
            flags["gnu_stack_x"] = bool(s["p_flags"] & 1)
        if s["p_type"] == "PT_GNU_RELRO":
            flags["relro"] = True
        if s["p_type"] == "PT_INTERP":
            flags["interp"] = s.get_interp_name()
    bind_now = pie_flag = False
    needed = []
    for sec in elf.iter_sections():
        if isinstance(sec, DynamicSection):
            for t in sec.iter_tags():
                tag = t.entry.d_tag
                if tag == "DT_BIND_NOW" or (tag == "DT_FLAGS" and t.entry.d_val & 0x8) or \
                        (tag == "DT_FLAGS_1" and t.entry.d_val & 0x1):
                    bind_now = True
                if tag == "DT_FLAGS_1" and t.entry.d_val & 0x08000000:
                    pie_flag = True
                if tag == "DT_NEEDED":
                    needed.append(t.needed)
    imports, defined = set(), {}
    for sec in elf.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                if not sym.name:
                    continue
                if sym["st_shndx"] == "SHN_UNDEF":
                    imports.add(sym.name.split("@")[0])
                elif sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
                    defined[sym.name] = sym["st_value"]
    sections = [{"name": s.name, "type": s["sh_type"], "addr": hex(s["sh_addr"]), "size": s["sh_size"],
                 "flags": s["sh_flags"]} for s in elf.iter_sections()]
    strs = {}
    for name in (".rodata", ".data"):
        s = elf.get_section_by_name(name)
        if s is not None:
            strs[name] = _strings(s.data())
    e_type = h["e_type"]
    static = not flags["interp"] and not needed
    result = {
        "file": path.name,
        "header": {"class": h["e_ident"]["EI_CLASS"], "endianness": h["e_ident"]["EI_DATA"], "type": e_type,
                   "machine": h["e_machine"], "entry": hex(h["e_entry"]), "sections": h["e_shnum"],
                   "segments": h["e_phnum"]},
        "interpreter": flags["interp"], "needed": needed, "statically_linked": static,
        "sections": sections, "segments": segs,
        "imports": sorted(imports), "dangerous_imports": sorted(i for i in imports if i in DANGEROUS),
        "defined_functions": len(defined),
        "strings": strs,
        "protections": {
            "nx": flags["gnu_stack_x"] is False,
            "pie": e_type == "ET_DYN" and (flags["interp"] is not None or pie_flag),
            "relro": "Full" if flags["relro"] and bind_now else ("Partial" if flags["relro"] else "None"),
            "canary": bool({"__stack_chk_fail", "__stack_chk_guard"} & (imports | set(defined))),
            # Only imported *_chk calls show the program was built with FORTIFY. A static binary
            # contains libc's own *_chk implementations, so it cannot be judged this way: None.
            "fortify": None if static else sorted(i for i in imports if i.startswith("__") and i.endswith("_chk")
                                                  and i != "__stack_chk_fail"),
        },
        "disassembly": {"entry": disassemble(elf, raw, h["e_entry"])},
    }
    for fn in functions:
        if fn in defined:
            result["disassembly"][fn] = disassemble(elf, raw, defined[fn])
    return result
