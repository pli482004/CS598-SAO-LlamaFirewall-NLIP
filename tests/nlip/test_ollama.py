"""Check the local model receives the same action contract as the Codex principal."""

import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from nlip_eval import ollama as nlip_ollama


class OllamaPilotTests(unittest.TestCase):
    def test_structured_action_request_and_usage(self):
        schema = {"type": "object", "properties": {
            "tool": {"type": "string"}, "arguments_json": {"type": "string"},
            "final_response": {"type": "string"}},
            "required": ["tool", "arguments_json", "final_response"]}
        args = SimpleNamespace(model="gpt-oss:20b", effort="medium", timeout=10)

        def fake_open(request, timeout):
            self.assertEqual(timeout, 10)
            body = json.loads(request.data)
            self.assertEqual(body["model"], "gpt-oss:20b")
            self.assertIn("arguments", body["format"]["required"])
            self.assertNotIn("arguments_json", body["format"]["required"])
            self.assertEqual(body["think"], "medium")
            self.assertEqual(body["messages"][0]["role"], "system")
            self.assertIn('"case": 1', body["messages"][1]["content"])
            return io.BytesIO(json.dumps({"message": {"content":
                                           '{"tool":"","arguments":{},"final_response":"done"}'},
                                           "prompt_eval_count": 42, "eval_count": 7}).encode())

        with TemporaryDirectory() as directory, patch.object(nlip_ollama, "urlopen", fake_open):
            output, stats = nlip_ollama.call("principal", "m1", "system", {"case": 1},
                                             schema, args, Path(directory) / "calls.jsonl")
        self.assertEqual(output, {"tool": "", "arguments_json": "{}", "final_response": "done"})
        self.assertEqual((stats["input_tokens"], stats["output_tokens"]), (42, 7))
