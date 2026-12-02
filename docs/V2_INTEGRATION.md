# V2 integration: unified event schema, decision engine, SARIF and STIX export

Code: `src/integration/schema.py`, `src/integration/export.py`, `scripts/build_bundle.py`.
Outputs: `results/integration_bundle.json` (also served to the dashboard at `/lab`), `results/lab_findings.sarif`,
`results/federation_signals.stix.json`. All data is synthetic or fixtures.

## SecurityEvent
One record shape for every module (`code_lab`, `binary`, `memory`, `federation`, `analytics`):
`source_module, rule_id, title, severity, confidence, status, data_origin, asset, location, cwe, category,
exposure, evidence[], validation{}, priority, decision_reasons[], fingerprint`.

- Severity, status and confidence values follow the CyberShield `Finding` enums, so events could be imported
  into CyberShield later. **They are not imported now: D:\CyberSC main is unchanged.**
- `data_origin` is always `synthetic` or `fixture` here. The decision engine adds a reason line whenever it is not
  `authorized_real`.
- `fingerprint` = sha256 over module, rule, asset, location, CWE and category (category was added after federation
  alerts in one window collided).

Adapters: `from_fused`, which maps fusion statuses to confidence/status (Confirmed → confirmed/open, Needs Review →
likely or possible, Not Reproduced → low severity, kept for review). `from_elf` emits hardening events only for
protections that are actually missing. `from_memory` emits a sanitizer report, marked `remediated` when the fixed
twin runs clean. `from_federation_alert` emits aggregate-only events. `from_analytics` emits detector-level events.

## Decision engine (`decide`)
priority = severity weight (critical 5 … info 1) × confidence weight (confirmed 1.0, likely 0.7, possible 0.4,
unknown 0.2) × exposure weight (internet 1.0, unknown 0.8, internal 0.7). Plus 1 when a federation alert exists for
the same category, and × 0.1 for a validated fix. Every factor is written into `decision_reasons`, so the ranking
can be explained on the dashboard's evidence page. These weights are a transparent heuristic and were not fitted
to data.

## SARIF 2.1.0 (code, binary, memory events)
| SARIF field | Source |
|---|---|
| `tool.driver.rules[].id` / `properties.cwe` | `rule_id` / `cwe` |
| `results[].level` | severity → error / warning / note |
| `physicalLocation.artifactLocation.uri` / `region.startLine` | `asset` / first evidence line |
| `logicalLocations[].name` | route anchor or function |
| `partialFingerprints["cybershield/v1"]` | `fingerprint` (stable across runs, for deduplication in code-scanning UIs) |
| `properties` | confidence, status, priority, data_origin, decision_reasons, evidence sources |

Self-check (`sarif_selfcheck`): version, `tool.driver.name`, message text, ruleId present in rules, level enum.
Current bundle: 164 results, 0 errors. This is a structural check only. It was **not** validated against the full
JSON schema or uploaded to GitHub code scanning (no network or publishing was allowed).

## STIX 2.1 (federation events)
Each federation alert becomes a `report` object (`report_types: threat-report`) created by one `identity` object.
The aggregate evidence goes in `x_cybershield_*` custom properties, and the description states that no
organisation-level data is included. IDs use the `type--uuid` form; report IDs are uuid5 of the fingerprint
(stable). Self-check: required common properties, id prefix, `object_refs` on reports. Current file: 21 objects,
0 errors.

Fit and limits: a count-over-threshold has no STIX indicator pattern, so `report` is the honest container, not
`indicator`. Confidence is a fixed 50 because the study gives detection quality per configuration, not per alert.
The output was not exchanged over TAXII.

## Rebuilding
```powershell
cd D:\CyberSC-Security-Lab
.venv\Scripts\python.exe scripts\build_bundle.py
Copy-Item results\integration_bundle.json D:\AI-Workspace\cybersc-v2-dashboard\frontend\public\lab\
```
