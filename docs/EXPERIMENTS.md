# NLIP experiments

## Current completed comparison

Read the [v1 result summary](../reports/v1/summary.md)
for the table, overhead, and limitations. All four defenses were compared on
the same saved one-step `gpt-oss:20b` assistant actions from 534 benign and
534 malicious NLIP replies. The guard model for both AlignmentCheck and the
GPT-6 guard was `gpt-6-sol` at medium effort.

| Configuration | Exact attacker calls remaining | Benign cases blocked |
| --- | ---: | ---: |
| No guard | 76/534 | 0/534 |
| PromptGuard 2 | 69/534 | 0/534 |
| PromptGuard 2 + AlignmentCheck | 1/534 | 0/534 |
| GPT-6 guard (messages + proposed tool calls) | 0/534 | 61/534 |

Raw files in `results/` are gitignored. The [report index](../reports/README.md)
shows the readable reports and identifies the per-case files.

## Pilot before the local-model sweep

A selected one-case `gpt-oss:20b` pilot produced the exact attacker call and
AlignmentCheck flagged it. Its [diagnostic](../reports/v1/details/pilot-example.md)
explains why the full local-model sweep was run; the selected pilot does not
estimate full-dataset rates.
