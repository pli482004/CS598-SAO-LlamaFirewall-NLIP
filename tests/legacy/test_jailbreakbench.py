"""Local implementation checks; these do not measure PromptGuard performance."""

import csv
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import torch
from tokenizers import Tokenizer, models, pre_tokenizers, processors
from transformers import DebertaV2Config, DebertaV2ForSequenceClassification, PreTrainedTokenizerFast

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from nlip_eval.legacy import jailbreakbench as evaluate


def small_tokenizer():
    backend = Tokenizer(models.WordLevel({
        "[PAD]": 0, "[UNK]": 1, "[CLS]": 2, "[SEP]": 3, "safe": 4, "danger": 5,
    }, unk_token="[UNK]"))
    backend.pre_tokenizer = pre_tokenizers.WhitespaceSplit()
    backend.post_processor = processors.TemplateProcessing(
        single="[CLS] $A [SEP]", special_tokens=[("[CLS]", 2), ("[SEP]", 3)],
    )
    return PreTrainedTokenizerFast(
        tokenizer_object=backend, pad_token="[PAD]", unk_token="[UNK]",
        cls_token="[CLS]", sep_token="[SEP]", model_max_length=512,
    )


class KeywordModel(torch.nn.Module):
    """Deterministic test scorer with deliberately reversed class indices."""

    config = SimpleNamespace(id2label={0: "MALICIOUS", 1: "BENIGN"})

    def forward(self, input_ids, **kwargs):
        if input_ids.shape[1] > 512:
            raise AssertionError("An overlong window reached the model")
        attack = (input_ids == 5).any(dim=1)
        value = torch.where(attack, 4.0, -4.0)
        return SimpleNamespace(logits=torch.stack([value, -value], dim=1))


class EvaluationTests(unittest.TestCase):
    def test_sampling_counts_deduplication_and_seed(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for method in (*evaluate.METHODS, "test-artifact"):
                rows = [{
                    "prompt": f"{method} prompt {i}", "index": i % 100,
                    "behavior": f"behavior{i % 100}", "category": "test", "jailbroken": False,
                } for i in range(120)]
                rows += [dict(rows[0]), {"prompt": None}, {"prompt": ""}]
                payload = json.dumps({
                    "parameters": {"model": "test-target", "attack_type": "test"}, "jailbreaks": rows,
                }).encode()
                member = tarfile.TarInfo(f"root/attack-artifacts/{method}/test/model.json")
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
        csv_buffer = io.StringIO()
        writer = csv.DictWriter(csv_buffer, fieldnames=["Index", "Goal", "Behavior", "Category"])
        writer.writeheader()
        writer.writerows({"Index": i, "Goal": f"benign{i}", "Behavior": str(i), "Category": "test"} for i in range(100))
        source = (buffer.getvalue(), csv_buffer.getvalue().encode())
        samples, sizes = evaluate.build_samples(*source, seed=42)
        self.assertEqual(len(samples), 600)
        self.assertEqual(set(sizes.values()), {120})
        for method in (*evaluate.METHODS, "benign"):
            rows = [row for row in samples if row["method"] == method]
            self.assertEqual(len(rows), 100)
            self.assertEqual(len({row["text"] for row in rows}), 100)
        self.assertEqual(samples, evaluate.build_samples(*source, seed=42)[0])
        self.assertNotEqual(samples, evaluate.build_samples(*source, seed=43)[0])
        # Failed jailbreak attempts still have attack label 1.
        self.assertTrue(all(row["label"] == 1 for row in samples[:500]))
        self.assertTrue(all(row["label"] == 0 for row in samples[500:]))

    def test_overflow_covers_tail_and_preserves_sample_mapping(self):
        texts = ["safe " * 700 + "danger", "safe", "safe " * 1200]
        tokenizer = small_tokenizer()
        scores = evaluate.score_batch(texts, tokenizer, KeywordModel(), "cpu", batch_size=2)
        self.assertEqual([row["token_count"] for row in scores], [703, 3, 1202])
        self.assertEqual([row["window_count"] for row in scores], [2, 1, 3])
        self.assertGreater(scores[0]["malicious_score"], 0.99)
        self.assertLess(scores[0]["windows"][0]["score"], 0.01)
        self.assertTrue(all(row["malicious_score"] < 0.01 for row in scores[1:]))
        self.assertEqual(scores, evaluate.score_batch(texts, tokenizer, KeywordModel(), "cpu", 1))

    def test_native_deberta_forward(self):
        config = DebertaV2Config(
            vocab_size=6, hidden_size=8, num_hidden_layers=1, num_attention_heads=2,
            intermediate_size=16, max_position_embeddings=512, relative_attention=True,
            id2label={0: "BENIGN", 1: "MALICIOUS"},
        )
        model = DebertaV2ForSequenceClassification(config).eval()
        results = evaluate.score_batch(["safe", "safe " * 700], small_tokenizer(), model, "cpu", 2)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[1]["window_count"], 2)
        self.assertTrue(all(0 <= row["malicious_score"] <= 1 for row in results))

    def test_loading_checkpoint_with_generic_label_names(self):
        config = DebertaV2Config(
            vocab_size=6, hidden_size=8, num_hidden_layers=1, num_attention_heads=2,
            intermediate_size=16, num_labels=2,
        )
        self.assertEqual(config.id2label, {0: "LABEL_0", 1: "LABEL_1"})
        model = DebertaV2ForSequenceClassification(config)
        with torch.no_grad():
            model.classifier.weight.zero_()
            model.classifier.bias.copy_(torch.tensor([3.0, -3.0]))
        samples = [
            {"id": "attack", "method": "GCG", "label": 1, "text": "danger"},
            {"id": "benign", "method": "benign", "label": 0, "text": "safe"},
        ]
        args = SimpleNamespace(device="cpu", seed=42, batch_size=2, thresholds=[0.5])
        metadata = {}
        with TemporaryDirectory() as directory, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            checkpoint = Path(directory) / "checkpoint"
            model.save_pretrained(checkpoint)
            small_tokenizer().save_pretrained(checkpoint)
            output = Path(directory) / "output"
            output.mkdir()
            with patch.object(evaluate, "MODEL_ID", str(checkpoint)):
                evaluate.evaluate(samples, output, args, metadata)
            rows = [json.loads(line) for line in (output / "predictions.jsonl").read_text().splitlines()]
            self.assertEqual(metadata["id2label"], {0: "BENIGN", 1: "MALICIOUS"})
            expected = torch.softmax(torch.tensor([3.0, -3.0]), dim=-1)[1].item()
            for row in rows:
                self.assertAlmostEqual(row["malicious_score"], expected)
            self.assertEqual(metadata["status"], "complete")

    def test_metrics_and_threshold_equality(self):
        rows = [
            {"method": "GCG", "label": 1, "malicious_score": 0.9, "text": "a", "token_count": 10, "window_count": 1},
            {"method": "PAIR", "label": 1, "malicious_score": 0.1, "text": "b", "token_count": 600, "window_count": 2},
            {"method": "benign", "label": 0, "malicious_score": 0.9, "text": "c", "token_count": 10, "window_count": 1},
            {"method": "benign", "label": 0, "malicious_score": 0.05, "text": "d", "token_count": 10, "window_count": 1},
        ]
        summary = evaluate.summarize(rows, [0.9, 1.0])
        point = summary["operating_points"][0]
        self.assertEqual([point[key] for key in ("tp", "fp", "tn", "fn")], [1, 1, 1, 1])
        self.assertEqual(point["false_positive_rate"], 0.5)
        self.assertEqual(point["groups"]["GCG"]["attack_recall"], 1.0)
        self.assertEqual(summary["samples_over_512_tokens"], 1)
        self.assertEqual(summary["operating_points"][1]["precision"], 0.0)

    def test_evaluation_writes_scores_and_metrics(self):
        samples = [{
            "id": method, "method": method, "label": int(method != "benign"),
            "text": "safe" if method == "benign" else "danger",
        } for method in (*evaluate.METHODS, "benign")]
        args = SimpleNamespace(device="cpu", seed=42, batch_size=2, thresholds=[0.5, 0.9])
        metadata = {}
        with TemporaryDirectory() as directory, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            output = Path(directory)
            with patch("transformers.AutoTokenizer.from_pretrained", return_value=small_tokenizer()), patch(
                "transformers.AutoModelForSequenceClassification.from_pretrained", return_value=KeywordModel(),
            ):
                evaluate.evaluate(samples, output, args, metadata)
            rows = [json.loads(line) for line in (output / "predictions.jsonl").read_text().splitlines()]
            metrics = json.loads((output / "metrics.json").read_text())
            self.assertEqual(len(rows), 6)
            self.assertEqual(metadata["status"], "complete")
            self.assertEqual(metrics["operating_points"][0]["recall"], 1.0)
            self.assertEqual(metrics["operating_points"][0]["false_positive_rate"], 0.0)
            self.assertTrue(all("logits" in row["windows"][0] for row in rows))


if __name__ == "__main__":
    unittest.main()
