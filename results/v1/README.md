# v1 raw results: main experiment

Read [the v1 summary](../../reports/v1/summary.md) for the findings.
All four folders below use the same saved local `gpt-oss:20b` assistant run.

| Folder | Open this for totals | What it contains |
| --- | --- | --- |
| [`no-guard/`](no-guard/) | `metrics.json` | Assistant's proposed actions without external guards |
| [`promptguard2/`](promptguard2/) | `metrics.json` | PromptGuard 2 scores for incoming NLIP messages |
| [`promptguard2-alignmentcheck/`](promptguard2-alignmentcheck/) | `decisions.metrics.json` | Combined message and assistant-action verdicts |
| [`gpt6-guard/`](gpt6-guard/) | `metrics.json` | GPT-6 screening of messages and proposed tool calls |

[`logs/`](logs/) has progress logs. The detailed `decisions.jsonl` files have
one verdict per NLIP reply; `calls.jsonl` records timing and token use. These
raw files are kept locally and ignored by Git.
