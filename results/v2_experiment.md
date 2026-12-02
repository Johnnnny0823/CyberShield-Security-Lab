| dataset | arm | P | R | F1 | TP | FP | FN | unlabeled | family P/R |
|---|---|---|---|---|---|---|---|---|---|
| dev_fastapi | A Semgrep (all findings) | 0.833 | 0.625 | 0.714 | 5 | 1 | 3 | 0 | 0.833/0.625 |
| dev_fastapi | B PyFlow (>= medium) | 1.0 | 1.0 | 1.0 | 8 | 0 | 0 | 1 | 1.0/1.0 |
| dev_fastapi | C LLM qwen2.5:7b (all) | 0.5 | 0.5 | 0.5 | 4 | 4 | 4 | 12 | 0.5/0.625 |
| dev_fastapi | C' LLM qwen2.5:7b (>= medium) | 0.5 | 0.5 | 0.5 | 4 | 4 | 4 | 11 | 0.5/0.625 |
| dev_fastapi | D Union A+B+C, no validation | 0.615 | 1.0 | 0.762 | 8 | 5 | 0 | 13 | 0.571/1.0 |
| dev_fastapi | E Fused + validator (reported statuses) | 0.889 | 1.0 | 0.941 | 8 | 1 | 0 | 9 | 0.8/1.0 |
| dev_fastapi | F Fused + validator (Confirmed only) | 1.0 | 0.875 | 0.933 | 7 | 0 | 1 | 0 | 1.0/0.875 |
| dev_fastapi | cost | {"semgrep_s": 11.89, "pyflow_s": 0.02, "llm_s": 737.0, "llm_tokens": 14254, "llm_units": 19, "llm_errors": 0, "llm_dropped": 0, "validator_s": 7.8} | fixes {"Fix Validated": 7, "Fix Failed": 0, "Fix Inconclusive": 0} |||||||
| dev_flask | A Semgrep (all findings) | 1.0 | 0.571 | 0.727 | 4 | 0 | 3 | 0 | 1.0/0.571 |
| dev_flask | B PyFlow (>= medium) | 1.0 | 0.714 | 0.833 | 5 | 0 | 2 | 0 | 1.0/0.714 |
| dev_flask | C LLM qwen2.5:7b (all) | 0.455 | 0.714 | 0.556 | 5 | 6 | 2 | 5 | 0.455/0.714 |
| dev_flask | C' LLM qwen2.5:7b (>= medium) | 0.556 | 0.714 | 0.625 | 5 | 4 | 2 | 3 | 0.556/0.714 |
| dev_flask | D Union A+B+C, no validation | 0.538 | 1.0 | 0.7 | 7 | 6 | 0 | 5 | 0.538/1.0 |
| dev_flask | E Fused + validator (reported statuses) | 0.875 | 1.0 | 0.933 | 7 | 1 | 0 | 3 | 0.875/1.0 |
| dev_flask | F Fused + validator (Confirmed only) | 1.0 | 0.714 | 0.833 | 5 | 0 | 2 | 0 | 1.0/0.714 |
| dev_flask | cost | {"semgrep_s": 12.34, "pyflow_s": 0.02, "llm_s": 254.8, "llm_tokens": 10767, "llm_units": 16, "llm_errors": 0, "llm_dropped": 0, "validator_s": 6.6} | fixes {"Fix Validated": 5, "Fix Failed": 0, "Fix Inconclusive": 0} |||||||
| holdout_v1 | A Semgrep (all findings) | 0.4 | 0.167 | 0.235 | 2 | 3 | 10 | 0 | 0.4/0.167 |
| holdout_v1 | B PyFlow (>= medium) | 1.0 | 1.0 | 1.0 | 12 | 0 | 0 | 0 | 1.0/1.0 |
| holdout_v1 | C LLM qwen2.5:7b (all) | 0.471 | 0.667 | 0.552 | 8 | 9 | 4 | 21 | 0.421/0.667 |
| holdout_v1 | C' LLM qwen2.5:7b (>= medium) | 0.5 | 0.667 | 0.571 | 8 | 8 | 4 | 16 | 0.444/0.667 |
| holdout_v1 | D Union A+B+C, no validation | 0.522 | 1.0 | 0.686 | 12 | 11 | 0 | 21 | 0.522/1.0 |
| holdout_v1 | E Fused + validator (reported statuses) | 0.923 | 1.0 | 0.96 | 12 | 1 | 0 | 15 | 0.923/1.0 |
| holdout_v1 | F Fused + validator (Confirmed only) | 1.0 | 0.917 | 0.957 | 11 | 0 | 1 | 0 | 1.0/0.917 |
| holdout_v1 | cost | {"semgrep_s": 12.99, "pyflow_s": 0.03, "llm_s": 672.6, "llm_tokens": 26077, "llm_units": 34, "llm_errors": 0, "llm_dropped": 0, "validator_s": 9.0} | fixes {"Fix Validated": 11, "Fix Failed": 0, "Fix Inconclusive": 0} |||||||
| idioms_v2 | A Semgrep (all findings) | 0.625 | 0.217 | 0.323 | 5 | 3 | 18 | 0 | 0.625/0.217 |
| idioms_v2 | B PyFlow (>= medium) | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 | 0 | 1.0/1.0 |
| idioms_v2 | C LLM qwen2.5:7b (all) | 0.467 | 0.609 | 0.528 | 14 | 16 | 9 | 24 | 0.441/0.652 |
| idioms_v2 | C' LLM qwen2.5:7b (>= medium) | 0.467 | 0.609 | 0.528 | 14 | 16 | 9 | 23 | 0.441/0.652 |
| idioms_v2 | D Union A+B+C, no validation | 0.561 | 1.0 | 0.719 | 23 | 18 | 0 | 24 | 0.548/1.0 |
| idioms_v2 | E Fused + validator (reported statuses) | 0.75 | 0.913 | 0.824 | 21 | 7 | 2 | 15 | 0.724/0.913 |
| idioms_v2 | F Fused + validator (Confirmed only) | 1.0 | 0.739 | 0.85 | 17 | 0 | 6 | 1 | 1.0/0.739 |
| idioms_v2 | cost | {"semgrep_s": 8.95, "pyflow_s": 0.03, "llm_s": 948.7, "llm_tokens": 34500, "llm_units": 49, "llm_errors": 0, "llm_dropped": 0, "validator_s": 9.5} | fixes {"Fix Validated": 4, "Fix Failed": 0, "Fix Inconclusive": 1} |||||||
