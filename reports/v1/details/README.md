# v1 supporting files

Read the [main v1 summary](../summary.md) for the results. These files support
the counts in that report:

| File | Meaning |
| --- | --- |
| [`llamafirewall-summary.md`](llamafirewall-summary.md) | Original three-defense export before the GPT-6 guard was added |
| [`llamafirewall-cases.jsonl`](llamafirewall-cases.jsonl) | One case per line with PromptGuard 2 and AlignmentCheck decisions |
| [`llamafirewall-run-info.json`](llamafirewall-run-info.json) | Dataset, model settings, and hashes for the original export |
| [`gpt6-guard-metrics.json`](gpt6-guard-metrics.json) | Aggregate GPT-6 guard counts, latency, tokens, and cost estimate |
| [`gpt6-guard-run-info.json`](gpt6-guard-run-info.json) | GPT-6 guard settings and hashes of its local raw files |
| [`pilot-example.md`](pilot-example.md) | A selected example that motivated the full run; not a rate estimate |

The resumable raw files stay under `results/v1/` and are ignored by Git.
