# Git history rewrite for privacy (2026-12-03)

Before any publication, this repository's history was rewritten once with `git filter-repo` 2.47.0, for privacy only.
The rewrite was approved by the author and run on an independent copy. The original repository and a verified
private backup are kept offline.

## What changed
- The author's private email was replaced by the author's GitHub noreply address in every commit's author and
  committer fields. Author names and all author and committer dates are unchanged.
- Two historical versions of `docs/FINAL_EVIDENCE_AUDIT.md`, in the commits listed below as `0a2232f` and `bbdc5f7`,
  contained a local user directory path and the author's email. These strings were replaced with
  `[local-user-dir]` and `[redacted-email]`. No other file version changed.
- `git filter-repo` updated one abbreviated commit id inside one commit message (pre-rewrite `42f3049`).
- Every commit therefore has a new id. The commit after the rewrite (this note) updates
  `audit/splice_bundle_evaluation.py` to the new id of its base commit.

## What did not change (verified before this note was committed)
- Every file in every commit is byte-identical to the original (same git blob ids), except the two audit-document
  versions above.
- This includes the detection rules and algorithms, ground truth, holdout datasets, the freeze record
  (`holdout_v2_freeze.json`, hashes 13/13 still match), raw evaluation outputs, SARIF/STIX and all experiment results.
  The independent recount (`audit/recompute_holdout_v2.py`) still agrees with the stored scorer output for all 7 arms.
- Commit order, parent structure and dates are unchanged. holdout_v2 was not rerun, and no hash in the freeze record
  was updated.

## Old commit ids quoted in files
Files written before the rewrite quote the old ids. Several of them are protected evidence
(`docs/holdout_provenance/v2/provenance.json`, `results/integration_bundle.json`, `results/lab_findings.sarif`), so
they were deliberately **not** edited. Use this table to resolve the old ids:

| Old (quoted) | New | Commit |
|---|---|---|
| `62975b9` | `c799790` | Antigravity prototype snapshot |
| `387fb7c` | `429cd7b` | V1 analyzer freeze |
| `744ee48` | `6b28dbc` | V1 re-freeze |
| `42f3049` | `7c59231` | V1 held-out set and protocol |
| `d3ca0fd` | `f083d0e` | V1 final state (single held-out run) |
| `2178e76` | `dc5c172` | V2 freeze, before holdout_v2 existed |
| `da0395c` | `9138445` | holdout_v2 dataset, label review, adjudication |
| `4e845b5` | `55114c5` | dev experiment rerun; integration bundle generated from this state |
| `5b04104` | `737ace8` | Freeze Exception (Semgrep mounts) |
| `22c9e6b` | `e64f5f4` | holdout_v2 single run results |
| `a3665b5` | `b24334f` | V2 integration doc (bundle splice base) |
| `0a2232f` | `c8e9eaf` | final evidence audit |
| `bbdc5f7` | `7e4726b` | audit correction |
| `454ddbe` | `038604b` | research integrity closure |
