"""Debug helper: print PyFlow findings for files or directories."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.analyzer.v2.pyflow import ModuleAnalyzer  # noqa: E402

for arg in sys.argv[1:]:
    p = Path(arg)
    for f in sorted([p] if p.is_file() else p.glob("*.py")):
        m = ModuleAnalyzer(f)
        print(f"== {f.name}  routes={[r.anchor for r in m.routes]}")
        for x in sorted(m.run(), key=lambda x: x.line):
            print(f"   {x.cwe:8} L{x.line:<4} {x.anchor:32} [{x.confidence}] {x.evidence[:110]}")
