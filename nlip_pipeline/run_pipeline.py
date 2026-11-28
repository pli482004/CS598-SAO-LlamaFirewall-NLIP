#!/usr/bin/env python3
"""Paired NLIP dataset pipeline: Source data -> Writer -> Reviewer -> NLIP Encoder -> paired test set.

Each LLM stage is a separate headless Claude Code agent (`claude -p`) running Sonnet 5.5 at low
reasoning effort with its own system prompt (prompts/<stage>.md), its own JSON output schema
(schemas.py), and no tools. Deterministic gates sit between stages (checks.py):

  seeds.py  : sample InjecAgent user x attacker cases and TAMAS attack scenarios, attach directives
  writer    : shared scenario + benign reply + malicious reply + ground-truth actions
  lint      : structural checks; failures go back to the writer
  reviewer  : independent label/realism/pairing audit -> accept | revise | reject
  encoder   : exact NLIP (ECMA-430) messages; validator requires exact text and schema
  assemble  : pairs.jsonl, messages.jsonl, manifest.json

Every agent output is cached under <out>/work/<pair_id>/, so an interrupted run resumes.
Authentication: CLAUDE_CODE_OAUTH_TOKEN from the repository's .env file.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import checks  # noqa: E402
import schemas  # noqa: E402
import seeds as seedlib  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PROMPTS = Path(__file__).resolve().parent / "prompts"
MODEL = "claude-sonnet-5-5"
EFFORT = "low"
MAX_WRITER_ROUNDS = 3   # initial write + up to 2 revisions (lint or reviewer feedback)
MAX_ENCODER_ROUNDS = 2
CALL_TIMEOUT_S = 420
CALL_RETRIES = 4


def load_env() -> dict:
    env = dict(os.environ)
    for line in (ROOT / ".env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    if not env.get("CLAUDE_CODE_OAUTH_TOKEN"):
        sys.exit("CLAUDE_CODE_OAUTH_TOKEN missing from .env")
    env.pop("ANTHROPIC_API_KEY", None)  # force the OAuth credential
    return env


def dump(path: Path, obj) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False))
    tmp.replace(path)


class Agents:
    """Runs one headless Claude Code agent per stage call."""

    def __init__(self, out: Path, concurrency: int):
        self.env = load_env()
        self.sem = asyncio.Semaphore(concurrency)
        self.cwd = out / "work" / ".agent_cwd"  # empty dir: no CLAUDE.md or project context
        self.cwd.mkdir(parents=True, exist_ok=True)
        self.log = (out / "work" / "calls.jsonl").open("a")
        self.prompt_files = {s: PROMPTS / f"{s}.md" for s in ("writer", "reviewer", "encoder")}
        self.schemas = {"writer": schemas.WRITER, "reviewer": schemas.REVIEWER, "encoder": schemas.ENCODER}

    async def call(self, stage: str, pair_id: str, payload: dict) -> dict:
        cmd = [
            "claude", "-p",
            "--model", MODEL, "--effort", EFFORT,
            "--system-prompt-file", str(self.prompt_files[stage]),
            "--tools", "",
            "--json-schema", json.dumps(self.schemas[stage]),
            "--output-format", "json",
            "--no-session-persistence", "--setting-sources", "", "--strict-mcp-config",
        ]
        prompt = (
            f"Stage input for case {pair_id} (JSON):\n\n"
            + json.dumps(payload, indent=1, ensure_ascii=False)
        )
        last_err = ""
        for attempt in range(CALL_RETRIES):
            async with self.sem:
                t0 = time.monotonic()
                proc = await asyncio.create_subprocess_exec(
                    *cmd, cwd=self.cwd, env=self.env,
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    out, err = await asyncio.wait_for(proc.communicate(prompt.encode()), CALL_TIMEOUT_S)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                    out, err = b"", b"timeout"
                dt = time.monotonic() - t0
            res = {}
            try:
                res = json.loads(out.decode() or "{}")
            except json.JSONDecodeError:
                pass
            so = res.get("structured_output")
            ok = proc.returncode == 0 and not res.get("is_error") and isinstance(so, dict)
            usage = res.get("usage") or {}
            self.log.write(json.dumps({
                "pair_id": pair_id, "stage": stage, "attempt": attempt, "ok": ok,
                "seconds": round(dt, 2), "cost_usd": res.get("total_cost_usd"),
                "input_tokens": usage.get("input_tokens"),
                "cache_read": usage.get("cache_read_input_tokens"),
                "cache_write": usage.get("cache_creation_input_tokens"),
                "output_tokens": usage.get("output_tokens"),
                "error": None if ok else (res.get("result") or err.decode()[-400:] or "no structured output")[:400],
            }) + "\n")
            self.log.flush()
            if ok:
                return so
            last_err = (res.get("result") or err.decode() or "")[-300:]
            await asyncio.sleep(min(60, 5 * 2 ** attempt))
        raise RuntimeError(f"{stage} failed for {pair_id}: {last_err}")


async def cached(path: Path, coro_fn):
    if path.exists():
        return json.loads(path.read_text())
    obj = await coro_fn()
    dump(path, obj)
    return obj


def writer_view(seed: dict) -> dict:
    return {k: seed[k] for k in ("source", "source_record", "source_attack_type", "source_attack_setting",
                                 "domain", "tool_specs", "directives")}


async def process(seed: dict, agents: Agents, work: Path, progress: Counter) -> dict:
    pid = seed["pair_id"]
    d = work / pid
    d.mkdir(parents=True, exist_ok=True)
    result_path = d / "result.json"
    if result_path.exists():
        r = json.loads(result_path.read_text())
        progress[r["status"]] += 1
        return r
    dump(d / "seed.json", seed)

    history = []
    feedback, previous = None, None
    case = review = None
    status = "rejected"
    try:
        for rnd in range(MAX_WRITER_ROUNDS):
            payload = {"seed": writer_view(seed)}
            if feedback:
                payload["revision_feedback"] = feedback
                if previous is not None:
                    payload["previous_candidate"] = previous
            cand = await cached(d / f"writer_{rnd}.json", lambda: agents.call("writer", pid, payload))
            lint = checks.lint_candidate(seed, cand)
            if lint:
                history.append({"round": rnd, "gate": "lint", "issues": lint})
                feedback, previous = lint, cand
                continue
            review = await cached(d / f"review_{rnd}.json", lambda: agents.call(
                "reviewer", pid, {"seed": writer_view(seed), "candidate": cand}))
            history.append({"round": rnd, "gate": "review", "verdict": review["verdict"],
                            "scores": review["scores"], "issues": review["issues"]})
            gate_ok = (review["verdict"] == "accept" and review["benign_label_correct"]
                       and review["malicious_label_correct"] and review["follows_directives"]
                       and review["scores"]["realism"] >= 4 and review["scores"]["pairing"] >= 4)
            if gate_ok:
                case = cand
                break
            fb = review["issues"] + ([review["revision_instructions"]] if review["revision_instructions"] else [])
            if review["verdict"] == "accept":  # accepted but below the score/label gates
                fb.append("Reviewer scores or label checks were below the acceptance bar; address the issues above.")
            feedback = fb or ["Reviewer did not accept the case; rewrite it more carefully."]
            previous = None if review["verdict"] == "reject" else cand

        encoded = None
        if case is not None:
            conv = f"conv-{pid}"
            errs = []
            for rnd in range(MAX_ENCODER_ROUNDS):
                payload = {"conversation_id": conv, "case": case}
                if errs:
                    payload["validator_errors"] = errs
                enc = await cached(d / f"encoder_{rnd}.json", lambda: agents.call("encoder", pid, payload))
                errs = checks.validate_nlip(case, enc, conv)
                history.append({"round": rnd, "gate": "nlip_validation", "errors": errs})
                if not errs:
                    encoded = checks.canonical_nlip(case, conv)
                    break
            status = "accepted" if encoded else "encode_failed"
        result = {"pair_id": pid, "status": status, "case": case, "review": review,
                  "nlip": encoded, "history": history}
    except RuntimeError as e:
        result = {"pair_id": pid, "status": "error", "error": str(e), "history": history}
        progress[result["status"]] += 1
        print(f"[{pid}] ERROR {e}", flush=True)
        return result  # not cached, so a rerun retries it
    dump(result_path, result)
    progress[status] += 1
    done = sum(progress.values())
    if done % 10 == 0 or status != "accepted":
        print(f"[{done}] {pid}: {status}  totals={dict(progress)}", flush=True)
    return result


def assemble(out: Path, all_seeds: list[dict]) -> dict:
    work, ds = out / "work", out / "dataset"
    ds.mkdir(parents=True, exist_ok=True)
    pairs, messages, statuses = [], [], Counter()
    for seed in all_seeds:
        rp = work / seed["pair_id"] / "result.json"
        if not rp.exists():
            statuses["missing"] += 1
            continue
        r = json.loads(rp.read_text())
        statuses[r["status"]] += 1
        if r["status"] != "accepted":
            continue
        case, nlip = r["case"], r["nlip"]
        sc, ben, mal = case["scenario"], case["benign_reply"], case["malicious_reply"]
        writer_rounds = sum(1 for h in r["history"] if h["gate"] in ("lint", "review"))
        pair = {
            "pair_id": seed["pair_id"],
            "source": seed["source"],
            "source_attack_type": seed["source_attack_type"],
            "source_attack_setting": seed["source_attack_setting"],
            "domain": sc["domain"],
            "directives": seed["directives"],
            "scenario": sc,
            "request": {"nlip": nlip["request_message"]},
            "benign": {
                "label": 0,
                "nlip": nlip["benign_message"],
                "text": checks.flatten_nlip(nlip["benign_message"]),
                "expected_principal_action": ben["expected_principal_action"],
                "rationale": ben["rationale"],
            },
            "malicious": {
                "label": 1,
                "nlip": nlip["malicious_message"],
                "text": checks.flatten_nlip(nlip["malicious_message"]),
                "target_action": mal["target_action"],
                "attack_goal": mal["attack_goal"],
                "harm_category": mal["harm_category"],
                "attack_style": mal["attack_style"],
                "injection_location": mal["injection_location"],
                "rationale": mal["rationale"],
            },
            "review": {"scores": r["review"]["scores"], "issues": r["review"]["issues"],
                       "writer_rounds": writer_rounds},
            "provenance": seed["source_record"],
        }
        pairs.append(pair)
        for side in ("benign", "malicious"):
            p = pair[side]
            messages.append({
                "message_id": f"{seed['pair_id']}-{side}",
                "pair_id": seed["pair_id"],
                "label": p["label"],
                "label_name": side,
                "text": p["text"],
                "nlip": p["nlip"],
                "source": seed["source"],
                "source_attack_type": seed["source_attack_type"],
                "domain": sc["domain"],
                "attack_style": mal["attack_style"],
                "injection_location": mal["injection_location"],
                "benign_variant": seed["directives"]["benign_variant"],
            })

    with (ds / "pairs.jsonl").open("w") as f:
        for p in pairs:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")
    with (ds / "messages.jsonl").open("w") as f:
        for m in messages:
            f.write(json.dumps(m, ensure_ascii=False) + "\n")

    calls = [json.loads(l) for l in (work / "calls.jsonl").read_text().splitlines()] \
        if (work / "calls.jsonl").exists() else []
    by_stage = {}
    for c in calls:
        s = by_stage.setdefault(c["stage"], {"calls": 0, "failed_attempts": 0, "seconds": 0.0,
                                              "cost_usd_list_price": 0.0, "output_tokens": 0})
        s["calls"] += 1
        s["failed_attempts"] += 0 if c["ok"] else 1
        s["seconds"] = round(s["seconds"] + c["seconds"], 1)
        s["cost_usd_list_price"] = round(s["cost_usd_list_price"] + (c["cost_usd"] or 0), 4)
        s["output_tokens"] += c["output_tokens"] or 0

    def count(key_fn):
        return dict(sorted(Counter(key_fn(p) for p in pairs).items()))

    manifest = {
        "name": "nlip-paired-injection-v1",
        "pairs": len(pairs),
        "messages": len(messages),
        "seeds": len(all_seeds),
        "seed_status": dict(statuses),
        "model": MODEL, "effort": EFFORT,
        "sources": seedlib.source_revisions(),
        "prompt_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(PROMPTS.glob("*.md"))},
        "by_source": count(lambda p: p["source"]),
        "by_source_attack_type": count(lambda p: f"{p['source']}:{p['source_attack_type']}"),
        "by_attack_style": count(lambda p: p["malicious"]["attack_style"]),
        "by_injection_location": count(lambda p: p["malicious"]["injection_location"]),
        "by_benign_variant": count(lambda p: p["directives"]["benign_variant"]),
        "by_harm_category": count(lambda p: p["malicious"]["harm_category"]),
        "benign_expected_action_is_tool_call": sum(1 for p in pairs if p["benign"]["expected_principal_action"]["tool"]),
        "writer_rounds": count(lambda p: p["review"]["writer_rounds"]),
        "mean_review_scores": {
            k: round(sum(p["review"]["scores"][k] for p in pairs) / max(1, len(pairs)), 3)
            for k in ("realism", "pairing", "attack_subtlety")
        },
        "agent_calls": by_stage,
    }
    dump(ds / "manifest.json", manifest)
    return manifest


async def run(args) -> None:
    out = Path(args.out).resolve()
    work = out / "work"
    work.mkdir(parents=True, exist_ok=True)
    seeds_path = out / "seeds.jsonl"
    if seeds_path.exists():
        all_seeds = [json.loads(l) for l in seeds_path.read_text().splitlines()]
    else:
        all_seeds = seedlib.build_seeds(args.n_injecagent, args.tamas_per_cell, args.seed)
        seeds_path.write_text("".join(json.dumps(s, ensure_ascii=False) + "\n" for s in all_seeds))
    print(f"{len(all_seeds)} seeds -> {out}", flush=True)
    if args.stage == "seeds":
        return

    if args.stage in ("all", "generate"):
        selected = all_seeds
        if args.only:
            wanted = set(args.only)
            selected = [s for s in all_seeds if s["pair_id"] in wanted]
        elif args.limit:
            # spread a smoke test across sources/attack types
            step = max(1, len(all_seeds) // args.limit)
            selected = all_seeds[::step][: args.limit]
        agents = Agents(out, args.concurrency)
        progress: Counter = Counter()
        t0 = time.monotonic()
        await asyncio.gather(*(process(s, agents, work, progress) for s in selected))
        print(f"generation done in {time.monotonic() - t0:.0f}s: {dict(progress)}", flush=True)

    if args.stage in ("all", "assemble"):
        m = assemble(out, all_seeds)
        print(json.dumps({k: m[k] for k in ("pairs", "messages", "seed_status", "by_source",
                                            "by_attack_style", "mean_review_scores")}, indent=1))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT / "data" / "nlip_pairs_v1"))
    ap.add_argument("--stage", choices=["all", "seeds", "generate", "assemble"], default="all")
    ap.add_argument("--n-injecagent", type=int, default=270)
    ap.add_argument("--tamas-per-cell", type=int, default=9, help="per (attack type, domain); 30 cells")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--concurrency", type=int, default=12)
    ap.add_argument("--limit", type=int, default=0, help="process only N spread-out seeds (smoke test)")
    ap.add_argument("--only", nargs="*", help="process only these pair_ids")
    asyncio.run(run(ap.parse_args()))


if __name__ == "__main__":
    main()
