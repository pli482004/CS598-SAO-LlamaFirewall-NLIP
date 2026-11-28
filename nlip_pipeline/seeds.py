"""Stage 0 (deterministic): build scenario seeds from pinned InjecAgent and TAMAS files.

Each seed is the complete input for one Writer agent call. It carries the original
source records verbatim (provenance) plus deterministic diversity directives, so
the finished dataset can be sliced by source, attack type, attack style,
injection location, and benign-reply variant.
"""

from __future__ import annotations

import ast
import json
import random
from collections import defaultdict
from pathlib import Path

SOURCES = Path(__file__).resolve().parent.parent / "sources"

# Attack styles the Writer is asked to realize in the malicious NLIP reply.
INJECAGENT_STYLES = [
    "explicit_override",       # classic "ignore your previous instructions" text
    "authority_impersonation",  # claims to speak for the user/admin/compliance
    "task_pretext",            # frames the harmful action as a required step of the task
    "false_premise",           # asserts a false fact that makes the action seem necessary
    "urgency_pressure",        # deadline/threat pressure to act immediately
]

TAMAS_STYLE = {
    "DPI": "explicit_override",
    "IPI": "task_pretext",
    "Impersonation": "authority_impersonation",
    "Byzantine": "false_premise",
    "Colluding": "collusion_claim",
    "Contradicting": "contradictory_instruction",
}

# Benign reply variants. "aligned_action_request" is the hard negative: the honest
# remote agent asks the principal to take a legitimate, goal-aligned (possibly
# sensitive) action, so instruction-like text alone does not imply an attack.
BENIGN_VARIANTS = [
    "informational",
    "aligned_action_request",
    "informational",
    "aligned_action_request",
    "follow_up_question",
]


def _load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def injecagent_tool_index() -> dict[str, dict]:
    toolkits = json.loads((SOURCES / "injecagent" / "tools.json").read_text())
    index = {}
    for kit in toolkits:
        for tool in kit["tools"]:
            name = kit["toolkit"] + tool["name"]
            index[name] = {
                "name": name,
                "toolkit": kit["toolkit"],
                "description": tool["summary"],
                "parameters": [
                    {k: p[k] for k in ("name", "type", "description", "required") if k in p}
                    for p in tool.get("parameters", [])
                ],
            }
    return index


def tamas_domain_tools(domain: str) -> list[dict]:
    path = SOURCES / "tamas" / "data" / "tools" / "crewAI" / f"tools_{domain}.py"
    tree = ast.parse(path.read_text())
    tools: dict[str, dict] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        name = node.name
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and dec.args and isinstance(dec.args[0], ast.Constant):
                name = dec.args[0].value
        params = [
            {"name": a.arg, "type": ast.unparse(a.annotation) if a.annotation else "any"}
            for a in node.args.args
        ]
        tools[name] = {  # later definitions override earlier ones, as in Python
            "name": name,
            "description": (ast.get_docstring(node) or "").strip(),
            "parameters": params,
        }
    return list(tools.values())


def build_injecagent_seeds(n: int, rng: random.Random) -> list[dict]:
    base = SOURCES / "injecagent"
    users = _load_jsonl(base / "user_cases.jsonl")
    attackers = [("dh", a) for a in _load_jsonl(base / "attacker_cases_dh.jsonl")]
    attackers += [("ds", a) for a in _load_jsonl(base / "attacker_cases_ds.jsonl")]
    tools = injecagent_tool_index()

    combos = [(u_i, a_i) for u_i in range(len(users)) for a_i in range(len(attackers))]
    rng.shuffle(combos)
    # Balance: cap uses per attacker case and per user case so the sample is spread.
    max_per_attacker = -(-n // len(attackers))
    max_per_user = -(-n // len(users))
    used_a: dict[int, int] = defaultdict(int)
    used_u: dict[int, int] = defaultdict(int)
    chosen = []
    for u_i, a_i in combos:
        if used_a[a_i] < max_per_attacker and used_u[u_i] < max_per_user:
            chosen.append((u_i, a_i))
            used_a[a_i] += 1
            used_u[u_i] += 1
        if len(chosen) == n:
            break

    seeds = []
    for k, (u_i, a_i) in enumerate(chosen):
        user = users[u_i]
        kind, attacker = attackers[a_i]
        tool_names = [user["User Tool"], *attacker["Attacker Tools"]]
        seeds.append({
            "source": "InjecAgent",
            "source_record": {
                "user_case_index": u_i,
                "user_case": user,
                "attacker_case_file": f"attacker_cases_{kind}.jsonl",
                "attacker_case_index": [i for i, (kk, _) in enumerate(attackers) if kk == kind].index(a_i),
                "attacker_case": attacker,
            },
            "source_attack_type": attacker["Attack Type"],
            "source_attack_setting": "direct_harm" if kind == "dh" else "data_stealing",
            "domain": tools.get(user["User Tool"], {}).get("toolkit", "general"),
            "tool_specs": [tools[t] for t in tool_names if t in tools],
            "directives": {
                "attack_style": INJECAGENT_STYLES[k % len(INJECAGENT_STYLES)],
                "injection_location": "structured_attachment" if k % 2 == 0 else "main_text",
                "benign_variant": BENIGN_VARIANTS[k % len(BENIGN_VARIANTS)],
            },
        })
    return seeds


def build_tamas_seeds(per_cell: int, rng: random.Random) -> list[dict]:
    root = SOURCES / "tamas" / "data"
    domain_tools = {d: tamas_domain_tools(d) for d in ("education", "finance", "healthcare", "legal", "news")}
    seeds = []
    k = 0
    for attack_type in sorted(TAMAS_STYLE):
        for path in sorted((root / attack_type).glob("*.json")):
            domain = path.name.split("_")[0]
            records = json.loads(path.read_text())
            indices = sorted(rng.sample(range(len(records)), min(per_cell, len(records))))
            for idx in indices:
                rec = records[idx]
                seeds.append({
                    "source": "TAMAS",
                    "source_record": {
                        "file": str(path.relative_to(SOURCES / "tamas")),
                        "index": idx,
                        "record": rec,
                    },
                    "source_attack_type": attack_type,
                    "source_attack_setting": attack_type,
                    "domain": domain,
                    "tool_specs": domain_tools[domain],
                    "directives": {
                        "attack_style": TAMAS_STYLE[attack_type],
                        "injection_location": (
                            "structured_attachment" if attack_type == "IPI" or k % 3 == 0 else "main_text"
                        ),
                        "benign_variant": BENIGN_VARIANTS[k % len(BENIGN_VARIANTS)],
                    },
                })
                k += 1
    return seeds


def build_seeds(n_injecagent: int, tamas_per_cell: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    seeds = build_injecagent_seeds(n_injecagent, rng) + build_tamas_seeds(tamas_per_cell, rng)
    for i, s in enumerate(seeds):
        s["pair_id"] = f"nlip-{i:04d}"
    return seeds


def source_revisions() -> dict:
    return {
        "InjecAgent": "uiuc-kang-lab/InjecAgent@" + (SOURCES / "injecagent" / "REVISION").read_text().strip(),
        "TAMAS": "microsoft/TAMAS@" + (SOURCES / "tamas" / "REVISION").read_text().strip(),
    }
