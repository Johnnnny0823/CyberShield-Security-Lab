# Lab sandbox for dynamic validation of synthetic targets.
# Base reuses the local CyberShield worker image (Python 3.12, fastapi, starlette, httpx).
FROM cybershield-worker:0.1.0
USER root
# /opt/venv was built without pip, so install into its site-packages with the system pip.
RUN pip install --no-cache-dir --target /opt/venv/lib/python3.12/site-packages flask==3.1.3
# Runs as nobody at `docker run` time (--user 65534); see src/sandbox/runner.py for the full flag set.
