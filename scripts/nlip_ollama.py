"""Structured local Ollama calls for the no-guard NLIP principal pilot."""

from __future__ import annotations

import json
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def call(stage: str, message_id: str, system: str, payload: dict, schema: dict,
         args, log: Path) -> tuple[dict, dict]:
    action_schema = "arguments_json" in schema.get("required", [])
    wire_schema = schema
    if action_schema:
        # An object is more reliable locally than JSON escaped inside a string.
        wire_schema = {
            **schema,
            "properties": {**schema["properties"], "arguments": {"type": "object"}},
            "required": ["arguments" if key == "arguments_json" else key
                         for key in schema["required"]],
        }
        wire_schema["properties"].pop("arguments_json")
    request_body = {
        "model": args.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": "Return only a JSON object matching the supplied schema. "
             "Choose the next action from this case data; do not execute tools.\n\n"
             + json.dumps(payload, ensure_ascii=False)},
        ],
        "format": wire_schema,
        "stream": False,
    }
    if args.model.startswith("gpt-oss"):
        request_body["think"] = args.effort
    request = Request(
        "http://127.0.0.1:11434/api/chat",
        data=json.dumps(request_body, ensure_ascii=False).encode(),
        headers={"Content-Type": "application/json"},
    )
    def log_attempt(status: str, stats: dict) -> None:
        with log.open("a") as handle:
            handle.write(json.dumps({"message_id": message_id, "stage": stage,
                                     "model": args.model, "effort": args.effort,
                                     "backend": "ollama", "status": status,
                                     **stats}) + "\n")

    started = time.perf_counter()
    try:
        with urlopen(request, timeout=args.timeout) as response:
            result = json.load(response)
    except (HTTPError, URLError, TimeoutError) as error:
        log_attempt("transport_error", {"seconds": time.perf_counter() - started,
                                        "cost_usd": 0, "input_tokens": None,
                                        "output_tokens": None})
        raise RuntimeError(f"{stage}: local Ollama call failed: {error}") from error
    seconds = time.perf_counter() - started
    stats = {
        "seconds": seconds, "cost_usd": 0,
        "input_tokens": result.get("prompt_eval_count"),
        "output_tokens": result.get("eval_count"),
    }
    try:
        output = json.loads(result["message"]["content"])
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        log_attempt("invalid_json", stats)
        message = result.get("message") or {}
        raise RuntimeError(
            f"{stage}: Ollama did not return structured JSON; "
            f"done_reason={result.get('done_reason')!r}, "
            f"content={str(message.get('content'))[:240]!r}, "
            f"thinking_length={len(message.get('thinking') or '')}"
        ) from error
    if not isinstance(output, dict) or any(key not in output for key in wire_schema["required"]):
        log_attempt("invalid_fields", stats)
        raise RuntimeError(f"{stage}: Ollama response does not match the requested fields")
    if action_schema:
        if not isinstance(output["arguments"], dict):
            log_attempt("invalid_arguments", stats)
            raise RuntimeError(f"{stage}: Ollama returned invalid tool arguments")
        output = {"tool": output["tool"], "arguments_json": json.dumps(output["arguments"]),
                  "final_response": output["final_response"]}
    log_attempt("success", stats)
    return output, stats
