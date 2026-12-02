You are an independent security label reviewer. Work only in /work/in. Do not run any of the Python files; read them as text.

Files: seven small Python web apps (*.py), context.json (the deployment/trust policy the labels must follow), candidates.json (44 (file, route anchor, CWE) triples to judge).

Task:
1. For EVERY candidate in candidates.json decide is_vulnerable (true/false) under the policy in context.json, from the code alone. Give a one-sentence reason quoting the decisive code, and confidence (low/medium/high).
2. List any ADDITIONAL real vulnerabilities you find that are not among the candidates (file, anchor as "METHOD /path", CWE id, reason). Use only these CWE ids: CWE-89, CWE-22, CWE-79, CWE-306, CWE-862, CWE-352, CWE-942, CWE-644, CWE-798, CWE-327, CWE-328, CWE-916, CWE-330.

Do not guess from file names or route names; judge the code. Your final message must be ONLY this JSON:
{"labels":[{"id":"H2-01","is_vulnerable":true,"confidence":"high","reason":"..."}],"additional":[{"file":"...","anchor":"...","cwe":"...","reason":"..."}]}
