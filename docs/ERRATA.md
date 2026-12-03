# Errata

Corrections to explanatory text. Research evidence (frozen files, datasets, labels, raw outputs, SARIF/STIX) is never
edited to apply a correction; when a protected file carries an outdated description, the correction is recorded here
instead. Earlier wording stays visible in the git history.

## E-1 (2026-12-03): range of the fused arm's unknown precision on holdout_v2

**Wrong:** "overall precision is unknown, between 30.30% and 83.33%" (`docs/HOLDOUT_V2_RESULTS.md`,
`docs/V2_REPORT.md` §8, `docs/FINAL_EVIDENCE_AUDIT.md` §11.5).

**Why it was wrong:** 83.33% (10/12) is the precision over the 12 labelled reports only. It is not an upper bound: if
some of the 21 unlabeled reports were correct, the overall precision could exceed 83.33%.

**Correct:**

| Quantity | Value |
|---|---|
| Total reports | 33 |
| TP / FP / Unlabeled | 10 / 2 / 21 |
| Labeled-only precision | 10/12 = 83.33% |
| Conservative lower bound (all unlabeled wrong) | 10/33 = 30.30% |
| Theoretical upper bound (all unlabeled right) | 31/33 = 93.94% |
| Overall precision | **Unknown** |

The bounds assume that the existing labels are correct, that every report is scored at the same unit
(file, route, CWE), and that each unlabeled report can be classified as either right or wrong. They are not a
statistical confidence interval and do not mean the true precision is known.

**Protected files:** no protected file states the wrong range. `results/integration_bundle.json` and
`scripts/build_bundle.py` give the labeled-only and conservative values and "overall unknown", which remain correct.

## E-2 (2026-12-03, earlier closure): double rounding
Method D's recall and F1 were once shown as 0.77 and 0.61 (double-rounded); the values are 0.76 and 0.60. The family
and dev-set tables were recomputed from integer counts with a single half-up rounding. Details:
`docs/FINAL_EVIDENCE_AUDIT.md` §11.
