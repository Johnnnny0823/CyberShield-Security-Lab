# CyberShield Code Security Lab

Standalone research prototype for AI-assisted vulnerability analysis, independent evidence validation, and remediation/regression verification. Kept completely separate from `D:\CyberSC` (CyberShield AI).

## Quickstart (Reproducible Execution)

```powershell
cd D:\CyberSC-Security-Lab

# 1. Run automated test suite (security controls, validator, ELF, ASan)
.\.venv\Scripts\python.exe -m pytest -v

# 2. Run 3-arm controlled experiment (Dev Set + Held-out Set)
.\.venv\Scripts\python.exe cli.py run-experiment

# 3. Validate FastAPI vulnerable vs patched app
.\.venv\Scripts\python.exe cli.py validate-web targets/dev_set/vuln_fastapi_app.py targets/dev_set/patched_fastapi_app.py --framework fastapi

# 4. Read-only ELF hardening analysis
.\.venv\Scripts\python.exe cli.py analyze-elf labs/elf/sample_unhardened.elf
.\.venv\Scripts\python.exe cli.py analyze-elf labs/elf/sample_hardened.elf

# 5. Memory Safety ASan lab
.\.venv\Scripts\python.exe cli.py run-asan-lab labs/memory_safety/oob_write.c
.\.venv\Scripts\python.exe cli.py run-asan-lab labs/memory_safety/uaf.c
```

See [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) and [docs/FINAL_REPORT.md](docs/FINAL_REPORT.md) for full details.
