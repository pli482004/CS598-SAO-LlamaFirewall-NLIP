# Adapting LlamaFirewall to NLIP

This project evaluates prompt-injection defenses on **534 paired NLIP tasks**.
The completed study uses a local `gpt-oss:20b` assistant and compares no guard,
PromptGuard 2, PromptGuard 2 + GPT-backed AlignmentCheck, and a GPT-6 guard
that checks messages and proposed tool calls.

**Read [the v1 result summary](reports/v1/summary.md)**
for the findings, latency, estimated cost, and limitations. The
[report index](reports/README.md) identifies the per-case files.
[BASELINES.md](docs/BASELINES.md) explains the method and commands;
[EXPERIMENTS.md](docs/EXPERIMENTS.md) records the completed comparison.
The [script guide](scripts/README.md) maps each run command to its output.
Raw, resumable model outputs stay in the gitignored [`results/`](results/README.md)
directory.

## Repository layout

| Location | Purpose |
| --- | --- |
| [`scripts/`](scripts/README.md) | Commands to run or export experiments |
| [`nlip_eval/`](nlip_eval/README.md) | Defense and assistant evaluation code |
| [`tests/`](tests/README.md) | Grouped checks for NLIP, dataset construction, and earlier work |
| `nlip_pipeline/` | Teammate's dataset generation pipeline |
| `data/` | The paired NLIP dataset |
| `docs/` | Experiment notes, method, and proposal |
| `results/` | Local raw runs (ignored by Git) |
| `reports/` | Readable results and compact audit records |

## Reproduce the comparison

Install dependencies from `requirements.txt`, obtain access to the gated PromptGuard 2 checkpoint, and install `gpt-oss:20b` in Ollama. Then follow [the experiment commands](docs/BASELINES.md) for the saved one-step comparison. The [main report](reports/v1/summary.md) contains the completed metrics and limitations.

## License

The original project software and its accompanying documentation are available
under the [MIT License](LICENSE). The vendored
[InjecAgent](sources/injecagent/LICENSE) and [TAMAS](sources/tamas/) materials
retain their upstream licenses. The MIT grant here covers project software and
documentation. Benchmark data under `data/` and `fixtures/` is outside that grant.
