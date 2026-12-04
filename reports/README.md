# Results

| Study | Assistant | What to read |
| --- | --- | --- |
| **[Main experiment](v1/summary.md)** | Local `gpt-oss:20b` | Four-way defense comparison, latency, and estimated cost |

The four configurations are **No guard**, **PromptGuard 2**,
**PromptGuard 2 + AlignmentCheck**, and **GPT-6 guard (messages + proposed
tool calls)**. The main summary contains all results in one place.

Supporting files are under `v1/details/`. Raw model-call
logs and resumable outputs stay in the gitignored
[`results/`](../results/README.md) directory.
