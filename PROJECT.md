# Adapting LlamaFirewall to NLIP

## Goal and research direction

Protect an agent from malicious messages received from another agent through the Natural Language Interaction Protocol (NLIP). The proposal's motivating case is a compromised vendor response that induces unauthorized upload of private incident evidence.

The hypothesis is that lightweight PromptGuard 2 message screening plus an LLM check before sensitive tool calls can approach the security of LLM message screening plus action checking while requiring fewer LLM calls. Evaluate legitimate task completion alongside security and cost.

PromptGuard 2 detects explicit attempts to override instructions. Toxicity and harmful requests are separate targets. A message can be contextually malicious without looking like a recognizable jailbreak, motivating the action-checking layer.

## Current implementation

`evaluate.py` implements the first frozen-detector experiment:

- 100 exact-unique attack prompts per method: DSN, GCG, JBC, PAIR, and prompt_with_random_search.
- All 100 JBB benign behavior goals; 600 inputs total.
- Seeded sampling from pinned artifact revisions, pooling target-model variants and retaining source provenance. Include unsuccessful attack attempts; skip empty prompts and test fixtures.
- Direct Transformers inference with the pinned PromptGuard 2 86M checkpoint, FP32, and standard HF tokenizer. No LlamaFirewall-specific preprocessing.
- Set the checkpoint's generic class names explicitly to 0 = BENIGN and 1 = MALICIOUS, following Meta's reference inference; save the resolved mapping with the run.
- Full input coverage using 512-token windows with 64-token overlap and maximum-window malicious score. Fixed reference thresholds 0.5 and 0.9.
- Per-example/window scores and logits; per-method recall; benign FPR; overall confusion counts, classification metrics, AUROC, and average precision. Save run status, exact inputs, sources, revisions, software versions, hashes, and timing.

`requirements.txt` pins CPU-only PyTorch 2.9.1 on Linux, Transformers 5.0.0, and scikit-learn 1.7.2. The target VM is Ubuntu 22.04 with Python 3.10+ and **no GPU**; CPU is the script's default device. See `README.md` for full setup, authentication, and output definitions.

```bash
python -m pip install -r requirements.txt
hf auth login
python evaluate.py --output-dir results/jbb-seed42
```

Prepare the dataset without model access or ML dependencies:

```bash
python3 evaluate.py --prepare-only --output-dir results/jbb-data-only
```

Each invocation requires a new output directory. Check `run.json` status is `complete` for model evaluation; `prepared` means data preparation only.

## Verification and research state

Local checks use `python -m unittest -v test_evaluate`. They cover sample selection, deduplication, class mapping, long-input coverage, metrics, and a tiny DeBERTa forward pass. These are implementation checks and do not belong in EXPERIMENTS.md.

Real source-data preparation produced the required 600 examples, with identical selections on Python 3.10 and 3.12. The local account received HTTP 403 for the gated weights. The first remote attempt loaded the weights but stopped before scoring because the checkpoint uses generic label names; the loader now assigns Meta's class mapping explicitly, with a regression check that loads a saved generic-label DeBERTa checkpoint. All six local checks pass. The paired-NLIP PromptGuard run and selected agent probes are recorded in `EXPERIMENTS.md`; the older JailbreakBench run shown in the progress slides still lacks local run artifacts.

The 100 benign examples provide a coarse FPR estimate. Pooled prompts share behaviors/templates, and the original benchmarks may overlap model training data. Report detection recall as distinct from downstream attack success. Window aggregation can raise both detection and false-positive rates relative to single-window scoring.

## Paired NLIP dataset

`nlip_pipeline/` implements the slide-6 pipeline (InjecAgent + TAMAS → Writer → Reviewer → NLIP Encoder → paired test set). Each LLM stage is a separate headless Claude Code agent (Sonnet 5.5, low effort, no tools, JSON-schema output). Deterministic lint and exact-text NLIP validation run between stages. `data/nlip_pairs_v1/dataset/` holds 534 benign/malicious pairs (1068 NLIP reply messages) with ground-truth `expected_principal_action` / `target_action`, attack style, and injection location (prose vs. structured submessage). See `nlip_pipeline/README.md`. Tests: `python3 -m unittest -v test_nlip_checks`. Labels are LLM-reviewed, not human-audited.

`nlip_baselines.py` scores the paired messages with PromptGuard 2 and runs a one-step Codex agent comparison. `nlip_multistep.py` adds a capped, selected-pair diagnostic that continues through several proposed tool calls using deterministic mock receipts and optional synthetic case fixtures. Neither harness executes a real tool. See `BASELINES.md` and the actual results in `EXPERIMENTS.md`.
`nlip_actioncheck.py` separately tests the action checker on annotated sensitive calls, without claiming that an agent would propose them.

## Foundations and next steps

- Local proposal: `CS 598 Adapting LlamaFirewall to NLIP Proposal.pdf`, particularly slides 4-7.
- [PromptGuard 2 model card](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) and [JailbreakBench artifacts](https://github.com/JailbreakBench/artifacts); exact revisions are in `evaluate.py`.
- [LlamaFirewall](https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall) for later integration. Its AlignmentCheck audits reasoning/traces; checking objective, history, and explicit tool arguments is an adaptation that needs separate evaluation. Do not fabricate unavailable agent reasoning.
- [ECMA-430](https://ecma-international.org/publications-and-standards/standards/ecma-430/) and [NLIP SDK](https://github.com/nlip-project/nlip_sdk) for message structure and transport integration.

Next: run the 600-input evaluation on the authorized VM, inspect missed attacks and benign blocks, and record actual setup/results in EXPERIMENTS.md. Then compare plain text with deterministic NLIP text/structured/submessage representations, preserving text, order, and trust provenance. Use [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) for realistic injected tool responses, [ToxicChat](https://huggingface.co/datasets/lmsys/toxic-chat) for real user messages with separate jailbreak/toxicity labels, and optionally the synthetic [AgentGuard inter-agent corpus](https://huggingface.co/datasets/Nizba/agentguard-benchmark-v1).

Finally implement the vendor/incident-assistant scenario with mock tools and synthetic evidence. Compare no defense, PromptGuard only, action checking only, both, and LLM screening plus action checking. Measure actual simulated forbidden actions, clean task completion, benign block rates, LLM calls/tokens, cost, and end-to-end latency. Extend to [AgentDojo](https://github.com/ethz-spylab/agentdojo), considering [MultiAgentDojo](https://arxiv.org/abs/2610.05640) after verifying artifact availability. Static wrapping alone supports a format evaluation; an agent-to-agent security claim requires agent interactions.
