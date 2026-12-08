# ActionHound benchmark results

Reproduce with `python -m pip install '.[test]'` and `python benchmarks/run_bench.py`.

| Metric | Observed |
| --- | ---: |
| Labeled fixtures | 76 |
| GitHub Actions fixtures | 60 |
| GitLab CI fixtures | 16 |
| Workflow files across fixtures | 80 |
| Non-compliant fixtures | 38 |
| Hardened fixtures | 38 |
| True positives | 41 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 100.00% |
| Recall | 100.00% |
| Findings on hardened fixtures | 0 |
| Median ms per workflow | 0.650 |
| Reports valid against SARIF 2.1.0 schema | 76/76 |

The paired synthetic fixtures are labeled by file and rule ID with expected
finding counts. The reported precision and recall describe this corpus alone.

Timing is the median of 1140 warm wall-clock scans over 15
rounds per fixture. Each scan time is divided by its number of workflow files.
Composite actions are traversed during scanning. Fixture creation, rendering
and SARIF schema validation are outside the timed interval.

Measured with CPython 3.12.16, PyYAML 6.0.4
and jsonschema 4.26.0 on Linux x86_64.
