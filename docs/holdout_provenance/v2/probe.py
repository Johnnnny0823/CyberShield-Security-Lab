import sys; sys.path.insert(0, "D:/CyberSC-Security-Lab")
from pathlib import Path
from src.sandbox.runner import Sandbox
with Sandbox(Path("smoke_ds")) as sb:
    sb.load("c", "clinic_portal.py", "fastapi")
    for p in ["/clinic/documents/guide.txt", "/clinic/documents/..%2Fhours.txt", "/clinic/documents/%2E%2E%2Fhours.txt", "/clinic/documents/..", "/clinic/documents/..%5Chours.txt"]:
        r = sb.request("c", "GET", p); print(p, r.get("status"), (r.get("text") or "")[:60])
