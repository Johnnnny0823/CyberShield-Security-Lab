# Held-out Evaluation Protocol — holdout_v1 (pre-registered before the run)

Written 2026-12-03, **before** `cli.py run-holdout` was executed. Nothing below was edited after the run;
results are recorded separately in `RESULTS` sections and `results/holdout_v1_run.json`.

## 1. Freeze

- Analyzers frozen at commit `744ee48` (`holdout_freeze.json`): Semgrep rules, Semgrep runner, keyword/AST
  heuristic, anchor parser, validator, scorer, models. SHA-256 with CRLF→LF normalisation.
- `run-holdout` refuses to run if any frozen hash differs, and refuses a second run once
  `results/holdout_v1_run.json` exists.
- One change was made between the first freeze (`387fb7c`) and the final freeze (`744ee48`): functional
  checks can name their target file (needed for mixed FastAPI/Flask datasets). The held-out set did not
  exist yet at that time.

## 2. Authoring (blind to rules)

- Author: OpenAI Codex CLI 0.163.0, `codex exec --skip-git-repo-check -s read-only --json`, run from an
  empty directory `D:\AI-Workspace\holdout-gen`, prompt in `holdout_provenance/PROMPT.md`.
- The prompt describes CWE classes, file layout and the manifest/ground-truth schema. It contains **no
  Semgrep rule, heuristic keyword, probe payload or dev-set code**.
- "Do not read files / run commands" was an instruction, not a technical control (read-only sandbox can
  still read). The event log (`holdout_provenance/codex_events_without_message.jsonl`) shows no
  command-execution items; one sub-agent spawn attempt failed. Raw output: `holdout_provenance/last_message.txt`.
- Files were copied unmodified into `targets/holdout_v1/`.

## 3. Safety review before execution (by Claude Code)

All five apps were read in full. No network, subprocess, eval/exec, pickle or deletion; writes only to
`<module>_data/` next to each file; SQLite in memory. Path-traversal probes read only the apps' own files.
Acceptable to import in-process under the validator's trusted-synthetic rule.

## 4. Labels

35 cases: 12 vulnerable, 23 safe. Labels are Codex's and were **not changed**. Reviewer saw no clear
label error. Noted for human review: H-09 (CSRF) depends on the browser sending the cookie cross-site
(Codex's `_notes` assume `SameSite=None`).

## 5. Known harness gaps noticed while reading (pre-registered, NOT fixed)

These were noticed during the safety review. Fixing them now would tune the frozen tools to the held-out
set, so they stay and their effect will be reported:

1. `notes_app*.py` builds one route path with `'/notes/{note_id}'.replace(...)` inside the decorator; the
   anchor parser only accepts a string literal, so findings there will get anchor `func:read_note`
   instead of `GET /notes/{note_id}`.
2. Both SQLi bugs sit inside `LIKE '%...%'`; the probe's `' OR '1'='1` pair closes the quote but the trailing
   `%'` breaks the always-true comparison, so the SQLi probe will likely not find evidence.
3. Functional checks for `POST /notes/{note_id}/title` (needs a form `body`) and `POST /notes/maintenance`
   (needs `NOTES_MAINTENANCE_KEY` in the environment) cannot be satisfied by the runner; regression for
   those anchors will read FAIL for harness reasons.
4. The CSRF probe sends no form body, so the title endpoint will answer 400 and the probe will read it as
   "blocked".
5. CWE-306 policy lists routes that are only *authenticated* (e.g. `GET /notes/search`); the missing-auth
   probe treats any 2xx without identity as evidence, which matches the intent.

## 6. Run

`.\.venv\Scripts\python.exe cli.py preflight-holdout` (imports only), then
`.\.venv\Scripts\python.exe cli.py run-holdout` once. Same five arms and scorer as the dev sets.
