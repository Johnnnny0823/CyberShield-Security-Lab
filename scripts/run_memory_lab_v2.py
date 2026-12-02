import sys, json
sys.path.insert(0, '.')
from pathlib import Path
from src.memory_lab.sanitizer_runner import run_case
d = Path('labs/memory_safety'); rows = []
for f in sorted(d.rglob('*.c')):
    r = run_case(f, d); rows.append(r)
    print(f"{str(f.relative_to(d)):34} exit={r.get('exit_code')} detected={r.get('detected')} kind={r.get('kind')} at={r.get('location')}")
json.dump(rows, open('results/memory_lab_v2.json', 'w'), indent=2)
