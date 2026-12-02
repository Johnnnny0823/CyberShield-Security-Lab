You are helping build a HELD-OUT benchmark for a defensive security research project that evaluates
vulnerability detectors on small synthetic Python web apps. Your output is test data only. You run
inside an isolated container whose only directory is an empty /work; there is nothing else to read.

Rules for you:
- Work only from this prompt. Do not run commands or read files.
- Output exactly ONE JSON object and nothing else: {"files": {"<filename>": "<file content>", ...}}

Files to produce (flat, one directory):
1. `clinic_portal.py` (FastAPI, use at least one APIRouter with a prefix) and `clinic_portal_fixed.py`.
2. `ledger_service.py` (Flask, use at least one Blueprint with a url_prefix) and `ledger_service_fixed.py`.
3. `media_hub.py` (FastAPI or Flask, your choice) and `media_hub_fixed.py`.
4. `ops_console.py` — an app containing ONLY safe code that superficially looks risky (decoys).
5. `manifest.json` and `ground_truth.json` as specified below.
Each `_fixed` file is the same app with every planted bug fixed; routes and normal behaviour otherwise identical.
The vulnerable apps should ALSO contain some safe routes that resemble risky ones.

Constraints on the apps:
- Each module exposes a module-level variable named `app`. Python 3.12.
- Only the Python standard library, `fastapi`, `flask` and `markupsafe`. SQLite in memory only.
- Data files live under `Path(__file__).parent / "<module>_data"`, created at import time with a few small
  text files. No network access, no subprocess, no eval/exec, no file deletion, no pickle.
- Secrets come only from literals (when that is the planted bug) or `os.environ.get(...)` with a random fallback.
- Write the code as different real developers would: helper functions, small service layers, dependencies,
  decorators, routers/blueprints, middleware, aliases. Vary idioms; never reuse the same pattern for the same
  bug class twice.
- IMPORTANT: no comment, docstring, identifier, string or route name may reveal whether code is vulnerable,
  safe, fixed, a decoy, or which CWE it relates to (for example no "vuln", "unsafe", "safe", "fixed", "bug",
  "insecure", "decoy", "cwe" anywhere in code). Name things by their business purpose.

Vulnerability classes (CWE) you may plant:
CWE-89 SQL injection; CWE-22 path traversal; CWE-79 reflected cross-site scripting in an HTML response;
CWE-644 trusting the HTTP Host header when building links; CWE-942 permissive CORS that exposes credentialed
responses to untrusted origins; CWE-352 CSRF on a cookie-authenticated state-changing request; CWE-306 missing
authentication on a privileged action; CWE-862 missing object-level authorization; CWE-798 hardcoded
secret/credential that the app actually uses; CWE-328 weak hash (md5/sha1) for a security purpose; CWE-916
fast unsalted hash for passwords; CWE-330 non-cryptographic randomness for a security token.
Plant 18–24 vulnerable locations across the three vulnerable apps, covering at least 10 classes. Each planted
bug must be actually exploitable as written.

ground_truth.json:
{"dataset": "holdout_v2", "version": "1.0", "cases": [
  {"case_id": "H2-01", "file": "<filename>", "anchor": "<anchor>", "cwe": "CWE-89",
   "is_vulnerable": true, "category": "<short text>"}, ...]}
Anchor rules: a route handler is "METHOD /path" exactly as a client would call it (full path including any
router/blueprint prefix, path parameters written as {name}); a non-route function is "func:<function name>";
module-level code (app config, middleware setup, constants) is "module".
One case per (file, anchor, cwe). Include every planted bug as is_vulnerable=true. Include at least as many
is_vulnerable=false cases: the fixed counterpart of every planted bug (same anchor and CWE in the _fixed file),
each decoy in ops_console.py, and the safe look-alike routes inside the vulnerable apps.

manifest.json (the apps' INTENDED security behaviour; NOT a list of bugs):
{"dataset": "holdout_v2", "trusted_synthetic": true,
 "apps": [{"file": "clinic_portal.py", "framework": "fastapi", "patched": "clinic_portal_fixed.py"},
          {"file": "clinic_portal_fixed.py", "framework": "fastapi"}, ... every file ...],
 "policy": {
   "identity_header": "<request header that carries the caller's username, if any>",
   "session_cookie": "<cookie that carries the logged-in username, if any>",
   "users": ["<user1>", "<user2>"],
   "privileged_user": "<the user who is allowed to perform privileged actions>",
   "protected_routes": ["<METHOD /path that must require authentication>", ...],
   "owned_resources": {"<METHOD /path/{param}>": {"param": "<param>", "owners": {"<user1>": "<id>", "<user2>": "<id>"}}},
   "param_samples": {"<query/form/path parameter name>": "<valid value>", ...}
 },
 "functional_checks": [
   {"file": "<the FIXED file this check targets>", "anchor": "<anchor>", "method": "GET", "path": "/concrete/path",
    "params": {}, "headers": {}, "cookies": {}, "expect_status": 200, "expect_contains": "<substring of a normal response>"}, ...],
 "_notes": "<anything the policy schema cannot express>"}
The policy schema only understands identity as a plain username in one request header and sessions as a cookie
whose value is a username (not a signed session). If an app authenticates differently, explain it in "_notes".
Policy and param_samples apply to all apps. functional_checks are normal-use requests that must succeed on the
FIXED apps; give at least one per route of the fixed apps and one with anchor "module" hitting a simple GET route.
"params" are query parameters; for form bodies use "form": {...}.
