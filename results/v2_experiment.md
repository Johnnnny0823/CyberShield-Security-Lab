| dataset | arm | P | R | F1 | TP | FP | FN | unlabeled | family P/R |
|---|---|---|---|---|---|---|---|---|---|
| dev_fastapi | A Semgrep (all findings) | 0.833 | 0.625 | 0.714 | 5 | 1 | 3 | 0 | 0.833/0.625 |
| dev_fastapi | B PyFlow (>= medium) | 1.0 | 1.0 | 1.0 | 8 | 0 | 0 | 1 | 1.0/1.0 |
| dev_fastapi | C LLM qwen2.5:7b (all) | 0.6 | 0.75 | 0.667 | 6 | 4 | 2 | 9 | 0.583/0.875 |
| dev_fastapi | C' LLM qwen2.5:7b (>= medium) | 0.667 | 0.75 | 0.706 | 6 | 3 | 2 | 8 | 0.636/0.875 |
| dev_fastapi | D Union A+B+C, no validation | 0.615 | 1.0 | 0.762 | 8 | 5 | 0 | 10 | 0.571/1.0 |
| dev_fastapi | E Fused + validator (reported statuses) | 1.0 | 1.0 | 1.0 | 8 | 0 | 0 | 8 | 0.889/1.0 |
| dev_fastapi | F Fused + validator (Confirmed only) | 1.0 | 0.875 | 0.933 | 7 | 0 | 1 | 0 | 1.0/0.875 |
| dev_fastapi | cost | {"semgrep_s": 106.25, "pyflow_s": 0.03, "llm_s": 966.6, "llm_tokens": 13963, "llm_units": 19, "llm_errors": 0, "llm_dropped": 0, "validator_s": 7.5} | fixes {"Fix Validated": 7, "Fix Failed": 0, "Fix Inconclusive": 0} |||||||
| dev_flask | A Semgrep (all findings) | 1.0 | 0.571 | 0.727 | 4 | 0 | 3 | 0 | 1.0/0.571 |
| dev_flask | B PyFlow (>= medium) | 1.0 | 0.714 | 0.833 | 5 | 0 | 2 | 0 | 1.0/0.714 |
| dev_flask | C LLM qwen2.5:7b (all) | 0.556 | 0.714 | 0.625 | 5 | 4 | 2 | 6 | 0.556/0.714 |
| dev_flask | C' LLM qwen2.5:7b (>= medium) | 0.556 | 0.714 | 0.625 | 5 | 4 | 2 | 3 | 0.556/0.714 |
| dev_flask | D Union A+B+C, no validation | 0.636 | 1.0 | 0.778 | 7 | 4 | 0 | 6 | 0.636/1.0 |
| dev_flask | E Fused + validator (reported statuses) | 1.0 | 1.0 | 1.0 | 7 | 0 | 0 | 3 | 1.0/1.0 |
| dev_flask | F Fused + validator (Confirmed only) | 1.0 | 0.714 | 0.833 | 5 | 0 | 2 | 0 | 1.0/0.714 |
| dev_flask | cost | {"semgrep_s": 99.61, "pyflow_s": 0.02, "llm_s": 369.4, "llm_tokens": 10713, "llm_units": 16, "llm_errors": 0, "llm_dropped": 0, "validator_s": 4.0} | fixes {"Fix Validated": 5, "Fix Failed": 0, "Fix Inconclusive": 0} |||||||
| holdout_v1 | A Semgrep (all findings) | 0.4 | 0.167 | 0.235 | 2 | 3 | 10 | 0 | 0.4/0.167 |
| holdout_v1 | B PyFlow (>= medium) | 1.0 | 1.0 | 1.0 | 12 | 0 | 0 | 0 | 1.0/1.0 |
| holdout_v1 | C LLM qwen2.5:7b (all) | 0.471 | 0.667 | 0.552 | 8 | 9 | 4 | 19 | 0.421/0.667 |
| holdout_v1 | C' LLM qwen2.5:7b (>= medium) | 0.5 | 0.667 | 0.571 | 8 | 8 | 4 | 18 | 0.444/0.667 |
| holdout_v1 | D Union A+B+C, no validation | 0.522 | 1.0 | 0.686 | 12 | 11 | 0 | 19 | 0.522/1.0 |
| holdout_v1 | E Fused + validator (reported statuses) | 0.923 | 1.0 | 0.96 | 12 | 1 | 0 | 15 | 0.923/1.0 |
| holdout_v1 | F Fused + validator (Confirmed only) | 1.0 | 0.917 | 0.957 | 11 | 0 | 1 | 2 | 1.0/0.917 |
| holdout_v1 | cost | {"semgrep_s": 92.77, "pyflow_s": 0.07, "llm_s": 905.6, "llm_tokens": 25948, "llm_units": 34, "llm_errors": 0, "llm_dropped": 0, "validator_s": 8.0} | fixes {"Fix Validated": 11, "Fix Failed": 1, "Fix Inconclusive": 0} |||||||
| idioms_v2 | A Semgrep (all findings) | 0.625 | 0.217 | 0.323 | 5 | 3 | 18 | 0 | 0.625/0.217 |
| idioms_v2 | B PyFlow (>= medium) | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 | 0 | 1.0/1.0 |
| idioms_v2 | C LLM qwen2.5:7b (all) | 0.917 | 0.957 | 0.936 | 22 | 2 | 1 | 3 | 0.917/0.957 |
| idioms_v2 | C' LLM qwen2.5:7b (>= medium) | 0.917 | 0.957 | 0.936 | 22 | 2 | 1 | 3 | 0.917/0.957 |
| idioms_v2 | D Union A+B+C, no validation | 0.852 | 1.0 | 0.92 | 23 | 4 | 0 | 3 | 0.852/1.0 |
| idioms_v2 | E Fused + validator (reported statuses) | 0.885 | 1.0 | 0.939 | 23 | 3 | 0 | 3 | 0.885/1.0 |
| idioms_v2 | F Fused + validator (Confirmed only) | 1.0 | 0.739 | 0.85 | 17 | 0 | 6 | 0 | 1.0/0.739 |
| idioms_v2 | cost | {"semgrep_s": 108.28, "pyflow_s": 0.04, "llm_s": 807.2, "llm_tokens": 31704, "llm_units": 49, "llm_errors": 0, "llm_dropped": 0, "validator_s": 5.9} | fixes {"Fix Validated": 4, "Fix Failed": 0, "Fix Inconclusive": 0} |||||||
