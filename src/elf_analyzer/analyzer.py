from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

DANGEROUS_SYMBOLS = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "system", "popen"}


def analyze_elf_readonly(elf_path: Path) -> Dict[str, Any]:
    """Read-only static analysis of an ELF binary using pyelftools.

    Never executes the binary.
    """
    resolved = elf_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"ELF file not found: {resolved}")

    with open(resolved, "rb") as f:
        magic = f.read(4)
        if magic != b"\x7fELF":
            raise ValueError(f"Not a valid ELF binary (magic={magic!r}): {resolved}")
        f.seek(0)

        elf = ELFFile(f)
        header = elf.header
        e_ident = header["e_ident"]

        sections: List[Dict[str, Any]] = []
        for sec in elf.iter_sections():
            sections.append(
                {
                    "name": sec.name,
                    "type": sec["sh_type"],
                    "addr": hex(sec["sh_addr"]),
                    "size": sec["sh_size"],
                }
            )

        segments: List[Dict[str, Any]] = []
        has_gnu_stack = False
        nx_enabled = False
        has_gnu_relro = False

        for seg in elf.iter_segments():
            p_type = seg["p_type"]
            p_flags = seg["p_flags"]
            segments.append(
                {
                    "type": str(p_type),
                    "offset": hex(seg["p_offset"]),
                    "vaddr": hex(seg["p_vaddr"]),
                    "memsz": seg["p_memsz"],
                    "flags": p_flags,
                }
            )
            if p_type == "PT_GNU_STACK":
                has_gnu_stack = True
                # PF_X = 1; NX is enabled if PF_X is NOT set
                nx_enabled = (p_flags & 0x1) == 0
            elif p_type == "PT_GNU_RELRO":
                has_gnu_relro = True

        # Check BIND_NOW in .dynamic for Full RELRO
        has_bind_now = False
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                for tag in sec.iter_tags():
                    if tag.entry.d_tag == "DT_BIND_NOW":
                        has_bind_now = True
                    elif tag.entry.d_tag == "DT_FLAGS" and (tag.entry.d_val & 0x8):
                        has_bind_now = True
                    elif tag.entry.d_tag == "DT_FLAGS_1" and (tag.entry.d_val & 0x1):
                        has_bind_now = True

        if has_gnu_relro and has_bind_now:
            relro_status = "Full"
        elif has_gnu_relro:
            relro_status = "Partial"
        else:
            relro_status = "None"

        # PIE check: ET_DYN indicates PIE (or shared object)
        e_type = str(header["e_type"])
        pie_enabled = e_type == "ET_DYN"

        # Symbols & Stack Canary check
        imported_symbols: List[str] = []
        dangerous_imports: List[str] = []
        stack_canary = False

        for sec in elf.iter_sections():
            if isinstance(sec, SymbolTableSection):
                for sym in sec.iter_symbols():
                    name = sym.name
                    if not name:
                        continue
                    if name in ("__stack_chk_fail", "__stack_chk_guard"):
                        stack_canary = True
                    if sym["st_shndx"] == "SHN_UNDEF":
                        imported_symbols.append(name)
                        base_name = name.split("@")[0]
                        if base_name in DANGEROUS_SYMBOLS:
                            dangerous_imports.append(base_name)

        return {
            "file": str(resolved),
            "elf_header": {
                "class": str(e_ident["EI_CLASS"]),
                "endianness": str(e_ident["EI_DATA"]),
                "os_abi": str(e_ident["EI_OSABI"]),
                "type": e_type,
                "machine": str(header["e_machine"]),
                "entry_point": hex(header["e_entry"]),
            },
            "section_count": len(sections),
            "sections_sample": sections[:12],
            "segment_count": len(segments),
            "segments": segments,
            "symbols": {
                "imported_count": len(set(imported_symbols)),
                "dangerous_imports": sorted(set(dangerous_imports)),
            },
            "security_hardening": {
                "nx": nx_enabled if has_gnu_stack else False,
                "pie": pie_enabled,
                "relro": relro_status,
                "stack_canary": stack_canary,
            },
            "future_extensions": [
                "Ghidra headless decompilation & control-flow graph recovery",
                "Capstone disassembly for gadget/instruction-level auditing",
            ],
        }
