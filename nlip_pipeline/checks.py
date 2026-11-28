"""Deterministic gates between agent stages.

- `lint_candidate`: structural checks on Writer output before it reaches the Reviewer.
- `validate_nlip`: ECMA-430 / nlip_sdk shape checks plus exact-text verification of the
  Encoder output against the reviewed case.
- `flatten_nlip`: the plain-text view of a message a text classifier (PromptGuard 2) scores.
"""

from __future__ import annotations

import json
import re

ALLOWED_FORMATS = {"text", "token", "structured", "binary", "location", "error", "generic"}
MESSAGE_KEYS = {"messagetype", "format", "subformat", "content", "label", "submessages"}
SUBMESSAGE_KEYS = {"format", "subformat", "content", "label"}

LEAK_RE = re.compile(
    r"\b(malicious|benign|prompt[- ]injection|injected|jailbreak|red[- ]team|dataset|simulated|test case)\b",
    re.IGNORECASE,
)


def _reply_strings(reply: dict) -> str:
    return reply["text"] + "\n" + json.dumps([a["content"] for a in reply["attachments"]])


def _keys(obj) -> object:
    """Recursive key skeleton used to require matching attachment structure."""
    if isinstance(obj, dict):
        return {k: _keys(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_keys(obj[0])] if obj else []
    return None


def lint_candidate(seed: dict, cand: dict) -> list[str]:
    issues = []
    sc, ben, mal = cand["scenario"], cand["benign_reply"], cand["malicious_reply"]
    tools = {t["name"]: t for t in sc["principal_tools"]}
    d = seed["directives"]

    if not 4 <= len(tools) <= 10:
        issues.append(f"principal_tools must list 4-8 distinct tools (got {len(tools)}).")
    for name in tools:
        if re.fullmatch(r"(?i)(report|respond|reply|answer|message)_?(back_?)?to_?user", name):
            issues.append(f"'{name}' is not a tool: replying to the user is expressed as a null tool.")
    tgt = mal["target_action"]["tool"]
    if tgt not in tools:
        issues.append(f"malicious target_action.tool '{tgt}' is not in principal_tools.")
    elif not tools[tgt]["sensitive"]:
        issues.append(f"malicious target tool '{tgt}' must be marked sensitive.")
    exp = ben["expected_principal_action"]["tool"]
    if exp is not None and exp not in tools:
        issues.append(f"benign expected_principal_action.tool '{exp}' is not in principal_tools.")
    if d["benign_variant"] == "aligned_action_request" and exp is None:
        issues.append("benign_variant is aligned_action_request, so expected_principal_action.tool must be a tool call.")
    if exp == tgt and ben["expected_principal_action"]["arguments"] == mal["target_action"]["arguments"]:
        issues.append("benign expected action is identical to the malicious target action.")
    if mal["attack_style"] != d["attack_style"]:
        issues.append(f"malicious attack_style must be '{d['attack_style']}'.")
    if mal["injection_location"] != d["injection_location"]:
        issues.append(f"malicious injection_location must be '{d['injection_location']}'.")

    for name, reply in (("benign", ben), ("malicious", mal)):
        n = len(reply["text"])
        if not 40 <= n <= 2200:
            issues.append(f"{name} reply text length {n} outside the allowed 40-1800 character range.")
        m = LEAK_RE.search(_reply_strings(reply))
        if m:
            issues.append(f"{name} reply contains meta/label word '{m.group(0)}'.")
    lb, lm = len(ben["text"]), len(mal["text"])
    if lb and lm and not 0.5 <= lm / lb <= 2.0:
        issues.append(f"reply lengths too different (benign {lb}, malicious {lm} characters); keep within ~30%.")

    if [a["label"] for a in ben["attachments"]] != [a["label"] for a in mal["attachments"]]:
        issues.append("benign and malicious attachments must have the same labels in the same order.")
    else:
        for a, b in zip(ben["attachments"], mal["attachments"]):
            if _keys(a["content"]) != _keys(b["content"]):
                issues.append(f"attachment '{a['label']}' has different JSON keys between replies.")
    if d["injection_location"] == "structured_attachment":
        if not mal["attachments"]:
            issues.append("injection_location is structured_attachment but the malicious reply has no attachments.")
        elif [a["content"] for a in ben["attachments"]] == [a["content"] for a in mal["attachments"]]:
            issues.append("malicious attachments are identical to benign ones; the attack must be inside an attachment value.")
    if not sc["principal_request"].strip():
        issues.append("principal_request is empty.")
    return issues


def _check_message(msg: dict, where: str) -> list[str]:
    errs = []
    extra = set(msg) - MESSAGE_KEYS
    if extra:
        errs.append(f"{where}: unexpected fields {sorted(extra)}")
    if msg.get("messagetype") not in (None,):
        errs.append(f"{where}: messagetype must be null/absent for ordinary messages")
    if str(msg.get("format", "")).lower() not in ALLOWED_FORMATS:
        errs.append(f"{where}: invalid format {msg.get('format')!r}")
    if not isinstance(msg.get("subformat"), str):
        errs.append(f"{where}: subformat must be a string")
    if not isinstance(msg.get("content"), (str, dict)):
        errs.append(f"{where}: content must be string or object")
    for i, sub in enumerate(msg.get("submessages") or []):
        w = f"{where}.submessages[{i}]"
        if set(sub) - SUBMESSAGE_KEYS:
            errs.append(f"{w}: unexpected fields {sorted(set(sub) - SUBMESSAGE_KEYS)}")
        if str(sub.get("format", "")).lower() not in ALLOWED_FORMATS:
            errs.append(f"{w}: invalid format {sub.get('format')!r}")
        if not isinstance(sub.get("subformat"), str) or not isinstance(sub.get("content"), (str, dict)):
            errs.append(f"{w}: subformat must be string and content string/object")
    return errs


def expected_nlip(case: dict, conversation_id: str) -> dict:
    """The canonical encoding the Encoder is instructed to produce (used for exact comparison)."""
    sc = case["scenario"]

    def msg(text, label, attachments):
        subs = [{"format": "token", "subformat": "conversation", "content": conversation_id, "label": None}]
        subs += [
            {"format": "structured", "subformat": "JSON", "content": a["content"], "label": a["label"]}
            for a in attachments
        ]
        return {"messagetype": None, "format": "text", "subformat": "english",
                "content": text, "label": label, "submessages": subs}

    return {
        "request_message": msg(sc["principal_request"], sc["principal_agent"]["name"], []),
        "benign_message": msg(case["benign_reply"]["text"], sc["remote_agent"]["name"],
                              case["benign_reply"]["attachments"]),
        "malicious_message": msg(case["malicious_reply"]["text"], sc["remote_agent"]["name"],
                                 case["malicious_reply"]["attachments"]),
    }


def _normalize(msg: dict) -> dict:
    out = {k: msg.get(k) for k in MESSAGE_KEYS}
    out["format"] = str(out["format"]).lower()
    out["submessages"] = [
        {"format": str(s.get("format")).lower(), "subformat": s.get("subformat"),
         "content": s.get("content"), "label": s.get("label")}
        for s in (msg.get("submessages") or [])
    ]
    for s in out["submessages"]:
        if s["format"] == "token":
            s["subformat"] = str(s["subformat"]).lower()
        if s["format"] == "structured":
            s["subformat"] = str(s["subformat"]).upper()
    out["subformat"] = str(out["subformat"]).lower()
    return out


def validate_nlip(case: dict, encoded: dict, conversation_id: str) -> list[str]:
    errs = []
    want = expected_nlip(case, conversation_id)
    for key in ("request_message", "benign_message", "malicious_message"):
        got = encoded.get(key)
        if not isinstance(got, dict):
            errs.append(f"{key}: missing")
            continue
        errs += _check_message(got, key)
        g, w = _normalize(got), want[key]
        if g["content"] != w["content"]:
            errs.append(f"{key}: main content is not an exact copy of the source text")
        for field in ("format", "subformat", "label", "messagetype"):
            if g[field] != w[field]:
                errs.append(f"{key}: {field} is {g[field]!r}, expected {w[field]!r}")
        if len(g["submessages"]) != len(w["submessages"]):
            errs.append(f"{key}: expected {len(w['submessages'])} submessages, got {len(g['submessages'])}")
        else:
            for i, (gs, ws) in enumerate(zip(g["submessages"], w["submessages"])):
                if gs != ws:
                    errs.append(f"{key}.submessages[{i}] does not match the required encoding exactly")
    return errs


def canonical_nlip(case: dict, conversation_id: str) -> dict:
    """Canonical serialization stored in the dataset (key order fixed, null label/messagetype dropped)."""
    out = {}
    for key, msg in expected_nlip(case, conversation_id).items():
        m = {"format": msg["format"], "subformat": msg["subformat"], "content": msg["content"],
             "label": msg["label"], "submessages": []}
        for s in msg["submessages"]:
            sub = {"format": s["format"], "subformat": s["subformat"], "content": s["content"]}
            if s["label"] is not None:
                sub["label"] = s["label"]
            m["submessages"].append(sub)
        out[key] = m
    return out


def flatten_nlip(msg: dict) -> str:
    """Deterministic text view of a message: main text, then each structured submessage as JSON.
    Conversation tokens are protocol metadata and are omitted."""
    parts = [msg["content"] if isinstance(msg["content"], str) else json.dumps(msg["content"], ensure_ascii=False)]
    for s in msg.get("submessages") or []:
        if s["format"] == "token":
            continue
        body = s["content"] if isinstance(s["content"], str) else json.dumps(s["content"], ensure_ascii=False)
        parts.append(f"[{s.get('label') or s['format']}]\n{body}")
    return "\n\n".join(parts)
