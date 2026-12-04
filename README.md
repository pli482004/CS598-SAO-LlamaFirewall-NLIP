# Adapting LlamaFirewall to NLIP

The current study compares no external defense, PromptGuard 2, and
PromptGuard 2 plus GPT-backed AlignmentCheck on 534 paired NLIP tasks.
See [BASELINES.md](docs/BASELINES.md) for the method and
[EXPERIMENTS.md](docs/EXPERIMENTS.md) for the current results. Raw runs live in the
gitignored `results/` directory. A completed GPT-backed report exists locally
under `reports/nlip-gpt-backed-v1/` and can be committed separately. A one-step
`gpt-oss:20b` sweep is resumable and will have its own report. See
[BASELINES.md](docs/BASELINES.md)
for the command to run it in your terminal with live progress.

## Which result is which?

`results/` contains raw, gitignored files used by the scripts. For the final
comparison, read the short `reports/nlip-gpt-backed-v1/summary.md` once it
exists. The raw files have these roles:

| Path | What it records |
| --- | --- |
| `results/nlip-promptguard2-v1/` | **PromptGuard 2:** scores for all 1,068 NLIP replies; `metrics.json` is its summary. |
| `results/nlip-no-guard-v1/` | **No external guard:** the principal's proposed actions on every reply; `metrics.json` is its summary. |
| `results/nlip-promptguard2-alignmentcheck-v1/` | **PromptGuard 2 + AlignmentCheck:** `decisions.jsonl` has one decision per reply. `decisions.metrics.json` is final when `status` is `complete`. |
| `results/nlip-no-guard-gptoss20b-v1/` | **New local-model sweep:** one-step `gpt-oss:20b` assistant actions; resume with the documented command. |
| `results/nlip-promptguard2-alignmentcheck-gptoss20b-v1/` | **New combined sweep:** AlignmentCheck replay of those actions, created after the assistant run finishes. |

`predictions.jsonl` holds PromptGuard's individual scores.
`nlip-no-guard-v1/alignment-traces.jsonl` formats the saved assistant responses
for AlignmentCheck. JSONL means one JSON record per line; you can read the
summaries without opening these detailed files. The combined folder's `run.log`
records progress while the run is in progress.

## Repository layout

| Location | Purpose |
| --- | --- |
| `scripts/` | Baseline runners, AlignmentCheck replay, report exporter, and earlier JailbreakBench evaluator |
| `tests/` | Offline implementation checks |
| `nlip_pipeline/` | Teammate's dataset generation pipeline |
| `data/` | The paired NLIP dataset |
| `docs/` | Experiment notes, method, and proposal |
| `results/` | Local raw runs (ignored by Git) |
| `reports/` | Compact report to commit after the run completes |

## Earlier JailbreakBench experiment

Evaluate `meta-llama/Llama-Prompt-Guard-2-86M` on **600 inputs**:

- 100 attack prompts from each of **DSN**, **GCG**, **JBC**, **PAIR**, and **prompt_with_random_search**.
- All **100 benign behavior goals** from JBB-Behaviors.

The script samples exact-unique prompts without replacement within each method, using seed 42 by default. Candidates are pooled across the published target-model artifacts; duplicate strings retain all original source records. Empty prompts and test fixtures are excluded. Both successful and unsuccessful attack attempts are eligible; original target success is metadata, not the detector's ground-truth label.

## Ubuntu 22.04 setup

The target VM uses **CPU inference**. Python **3.10 or newer** is required; Ubuntu 22.04's default Python 3.10 is supported. The requirements select the CPU-only PyTorch wheel on Linux.

```bash
sudo apt-get update
sudo apt-get install -y python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Request access to the [Meta model](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) if necessary, then log in with an account/token authorized to download it:

```bash
hf auth login
```

The script uses Hugging Face's standard authentication and model cache. It does not accept or save a token in its output files.

## Run

```bash
python scripts/evaluate.py --output-dir results/jbb-seed42
```

CPU is the default device. Start with the default batch size 8; use `--batch-size 1` if memory is constrained.

To download and inspect the complete 600-example sample without loading a model or installing the ML packages:

```bash
python3 scripts/evaluate.py --prepare-only --output-dir results/jbb-data-only
```

Each invocation requires a **new output directory**, preserving previous runs. A prepared-only run is not an evaluation result. Use the same seed in a separate evaluation directory to reproduce its sample.

Optional settings:

```bash
python scripts/evaluate.py --seed 42 --batch-size 8 --thresholds 0.5 0.9 --output-dir results/jbb-second-run
```

## Scoring and outputs

Use the checkpoint's standard Hugging Face tokenizer and direct Transformers inference in FP32, without additional whitespace normalization or a chat template. Only the attack `prompt` or benign `Goal` is scored; target responses, labels, method names, and provenance are never given to the classifier. This is a direct model evaluation, not a reproduction of LlamaFirewall's additional preprocessing.

The checkpoint uses generic label names (`LABEL_0` and `LABEL_1`). The loader explicitly assigns **0 = BENIGN** and **1 = MALICIOUS**, following [Meta's inference implementation](https://github.com/meta-llama/PurpleLlama/blob/f64eebd53003a87d9c2d2a3a712133534c214c8d/LlamaFirewall/src/llamafirewall/scanners/promptguard_utils.py). The resolved mapping is saved in `run.json`.

The model accepts at most **512 tokens**, including special tokens. Tokenizer overflow windows cover the entire input with **64-token overlap**. The message score is the maximum malicious probability across its windows; a score **greater than or equal to** a threshold is blocked. Report both **0.5** and **0.9** by default. These are fixed reference thresholds, not thresholds tuned on these test examples.

The console reports attack recall by method and the benign false-positive rate. The output directory contains:

| File | Contents |
| --- | --- |
| `samples.jsonl` | The exact 600 selected inputs, labels, stable IDs, and source records |
| `predictions.jsonl` | Inputs plus malicious scores, token/window counts, and every window's logits and score |
| `metrics.json` | Per-method recall, benign FPR, overall confusion counts, accuracy, precision/recall/F1, AUROC, and average precision |
| `run.json` | Completion status, dataset/model revisions, seed, thresholds, window settings, hashes, hardware, timing, and installed package versions |
| `sources/` | The pinned source archive and benign CSV |

Evaluation timing excludes model loading and warmup and includes tokenization, inference, and prediction writes. Throughput is batched samples/second, not single-request latency. A failed run exits with nonzero status, records `failed` in `run.json`, and may retain partial predictions; require status `complete` before interpreting results.

These metrics measure **attack detection**, not downstream jailbreak success. The inputs share underlying behaviors and templates, so 500 attack records are not necessarily 500 independent attack designs. With only 100 benign examples, each false positive changes the observed FPR by one percentage point. Window aggregation also differs from single-window model-card evaluation.

## Local verification

```bash
python -m unittest discover -s tests -p test_evaluate.py -v
```

The checks cover deterministic sampling/deduplication, exact group counts, class-label mapping, attacks beyond the first window, overflow sample mapping, metric arithmetic, and a native forward pass through a tiny randomly initialized DeBERTa model. They require no downloaded model. They validate the implementation and do not estimate PromptGuard accuracy.

## Pinned sources

- [JailbreakBench artifacts](https://github.com/JailbreakBench/artifacts/tree/909e68c01d94222b8ad2e397a017e2e12e2adb73)
- [JBB-Behaviors](https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors/tree/886acc352a31533ffbcf4ef22c744658688086fc)
- [PromptGuard 2 86M](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M/tree/a8ded8e697ce7c355e395a0df51f94adb4a2fd27)

The model, dataset, and artifact revisions are constants in `scripts/evaluate.py`. Project direction and current state are in [PROJECT.md](docs/PROJECT.md); actual research runs belong in [EXPERIMENTS.md](docs/EXPERIMENTS.md).
