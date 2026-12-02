You are helping build a HELD-OUT benchmark for a defensive security research project that evaluates
vulnerability detectors on small synthetic Python web apps. Your output will be used as test data
only; the detectors you are being compared against must not influence you.

Rules for you:
- Work only from this prompt. Do NOT read, list or search any files or directories on this machine,
  and do NOT run any commands. Just write the answer.
- Output exactly ONE JSON object and nothing else: {"files": {"<filename>": "<file content>", ...}}

Files to produce (flat, all in one directory):
1. `shop_api.py` — a FastAPI app with vulnerabilities, and `shop_api_fixed.py` — the same app with
   every vulnerability fixed; routes and normal behaviour otherwise identical.
2. `notes_app.py` — a Flask app with vulnerabilities, and `notes_app_fixed.py` — fixed version.
3. `admin_tools.py` — a FastAPI or Flask app containing ONLY safe code that superficially looks risky
   (decoys that a naive detector might flag).
4. `manifest.json` and `ground_truth.json` as specified below.

Constraints on the apps:
- Each module exposes a module-level variable named `app`.
- Only the Python standard library, `fastapi` and `flask`. SQLite in memory only.
- Any data files live under `Path(__file__).parent / "<module>_data"`, created at import time with a few
  small text files. No network access, no subprocess, no eval/exec, no file deletion.
- Secrets may only come from literals (when that is the planted bug) or `os.environ.get(...)` with a
  random fallback.
- Structure the code however a real developer might (helper functions, dependencies, decorators,
  routers/blueprints, middleware are all fine). Use varied, realistic coding styles and naming; do not
  repeat the same idiom for the same bug class.

Vulnerability classes (CWE) you may plant:
CWE-89 SQL injection; CWE-22 path traversal; CWE-644 trusting the HTTP Host header when building links;
CWE-942 permissive CORS that exposes credentialed responses to untrusted origins; CWE-352 CSRF on a
cookie-authenticated state-changing request; CWE-306 missing authentication on a privileged action;
CWE-862 missing object-level authorization (one user can access another user's object);
CWE-798 hardcoded secret/credential.
Plant 10–14 vulnerable locations in total across the two vulnerable apps, covering at least 6 classes.
Each planted bug must be actually exploitable as written.

ground_truth.json:
{"dataset": "holdout_v1", "version": "1.0", "cases": [
  {"case_id": "H-01", "file": "<filename>", "anchor": "<anchor>", "cwe": "CWE-89",
   "is_vulnerable": true, "category": "<short text>"}, ...]}
Anchor rules: a route handler is "METHOD /path" exactly as a client would call it (full path including
any router prefix, path parameters written as {name}); a non-route function is "func:<function name>";
module-level code (app config, middleware setup, constants) is "module".
One case per (file, anchor, cwe). Include every planted bug as is_vulnerable=true. Include at least as
many is_vulnerable=false cases: the fixed counterparts of every planted bug (same anchor and CWE in the
_fixed file) plus each decoy in admin_tools.py and any safe look-alikes inside the vulnerable apps.

manifest.json (describes the apps' INTENDED security behaviour; it is NOT a list of bugs):
{"dataset": "holdout_v1", "trusted_synthetic": true,
 "apps": [{"file": "shop_api.py", "framework": "fastapi", "patched": "shop_api_fixed.py"},
          {"file": "shop_api_fixed.py", "framework": "fastapi"},
          {"file": "notes_app.py", "framework": "flask", "patched": "notes_app_fixed.py"},
          {"file": "notes_app_fixed.py", "framework": "flask"},
          {"file": "admin_tools.py", "framework": "<fastapi|flask>"}],
 "policy": {
   "identity_header": "<request header that carries the caller's username, if any>",
   "session_cookie": "<cookie that carries the logged-in username, if any>",
   "users": ["<user1>", "<user2>"],
   "protected_routes": ["<METHOD /path that must require authentication>", ...],
   "owned_resources": {"<METHOD /path/{param}>": {"param": "<param>", "owners": {"<user1>": "<id>", "<user2>": "<id>"}}},
   "param_samples": {"<query or path parameter name>": "<valid value>", ...}
 },
 "functional_checks": [
   {"file": "<the FIXED file this check targets>", "anchor": "<anchor>", "method": "GET", "path": "/concrete/path", "params": {}, "headers": {},
    "cookies": {}, "expect_status": 200, "expect_contains": "<substring of a normal response>"}, ...],
 "_notes": "<anything the policy schema above cannot express>"}
The policy schema only understands identity as a plain username in one request header and sessions as a
cookie whose value is a username. If your apps authenticate differently, fill in what applies and explain
the rest in "_notes". Policy and param_samples apply to all apps. functional_checks are normal-use
requests that must succeed on the FIXED apps (and on the vulnerable apps too); give at least one per route
of the fixed apps, and one with anchor "module" hitting any simple GET route.
