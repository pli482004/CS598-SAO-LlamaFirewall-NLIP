# Raw results

Read the [v1 summary](../reports/v1/summary.md) for the findings. The folders
here contain resumable raw output and are ignored by Git; the README guides
are tracked. See [the main run](v1/README.md) for files within it.

| Folder | Meaning |
| --- | --- |
| `v1/no-guard/` | Local `gpt-oss:20b` assistant's saved proposed actions |
| `v1/promptguard2/` | PromptGuard 2 scores for the NLIP messages |
| `v1/promptguard2-alignmentcheck/` | Combined PromptGuard 2 and AlignmentCheck decisions |
| `v1/gpt6-guard/` | GPT-6 decisions on messages and proposed tool calls |
| `v1/logs/` | Progress logs for the main study |

Within a run,
`metrics.json` summarizes counts, `decisions.jsonl` records per-case
verdicts, and `calls.jsonl` records model-call timing and token use. JSONL
means one JSON object per line.
