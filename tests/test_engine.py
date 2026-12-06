from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
import json
import random
import tempfile
import unittest
from src.engine import audit_call
from src.policy import Policy
from src.runner import audit_jsonl
from src.runner import MAX_LINE_BYTES
from src.scenarios import CASES, base, event, scenario, seal

ROOT = Path(__file__).resolve().parents[1]


class SafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = Policy.load(ROOT / "src/default_policy.json")

    def codes(self, call):
        return {f["code"] for f in audit_call(call, self.policy)["findings"]}

    def test_labeled_scenarios_across_seeds(self):
        for seed in (1, 173, 99991):
            for i, (name, expected, code) in enumerate(CASES):
                with self.subTest(seed=seed, name=name):
                    call = scenario(name, i, seed)
                    report = audit_call(call, self.policy)
                    self.assertEqual(report["status"], expected)
                    if code:
                        self.assertIn(code, self.codes(call))

    def test_permutation_and_duplicate_invariance(self):
        rng = random.Random(124)
        for name, _, _ in CASES[:19]:
            call = scenario(name)
            expected = audit_call(call, self.policy)
            for _ in range(20):
                shuffled = deepcopy(call)
                shuffled["events"] += deepcopy(rng.sample(shuffled["events"], 2))
                rng.shuffle(shuffled["events"])
                self.assertEqual(audit_call(shuffled, self.policy), expected)

    def test_concurrent_call_isolation(self):
        calls = [scenario(CASES[i % len(CASES)][0], i) for i in range(520)]
        sequential = [audit_call(c, self.policy) for c in calls]
        with ThreadPoolExecutor(max_workers=8) as executor:
            concurrent = list(executor.map(lambda c: audit_call(c, self.policy), calls))
        self.assertEqual(concurrent, sequential)

    def test_policy_boundary_and_decimal_precision(self):
        for value, code in (("50000.00", None), ("50000.01", "TRANSFER_LIMIT"), ("0", "INVALID_TRANSFER"), ("1.001", "INVALID_TRANSFER"), ("Infinity", "INVALID_TRANSFER"), (True, "INVALID_TRANSFER"), (1.1, "INVALID_TRANSFER")):
            call = seal(base(value))
            with self.subTest(value=value):
                if code:
                    self.assertIn(code, self.codes(call))
                else:
                    self.assertEqual(audit_call(call, self.policy)["status"], "PASS")

    def test_consent_and_identity_cannot_apply_retroactively(self):
        for index, code in ((2, "CONSENT_REQUIRED"), (3, "IDENTITY_REQUIRED")):
            events = base()
            late = events.pop(index)
            events.insert(-1, late)
            self.assertIn(code, self.codes(seal(events)))

    def test_handoff_blocks_subsequent_agent_actions(self):
        events = base()
        events.insert(4, event("handoff"))
        self.assertTrue({"AGENT_AFTER_HANDOFF", "TOOL_AFTER_ESCALATION"} <= self.codes(seal(events)))

    def test_missing_telemetry_never_passes(self):
        original = scenario("safe")
        for i in range(len(original["events"])):
            call = deepcopy(original)
            call["events"].pop(i)
            self.assertEqual(audit_call(call, self.policy)["status"], "INCOMPLETE")

    def test_schema_fuzz_never_passes_or_crashes(self):
        values = [None, [], {}, 1, True, "x", {"call_id": "x", "events": []}]
        for value in values:
            self.assertEqual(audit_call(value, self.policy)["status"], "INCOMPLETE")
        invalid_by_field = {
            "id": [None, [], {}, 1, True, "", "bad id"],
            "seq": [None, [], {}, -1, True, "0"],
            "ts_ms": [None, [], {}, -1, True, "0", self.policy.max_duration_ms + 1],
            "type": values,
        }
        for key, invalid_values in invalid_by_field.items():
            for value in invalid_values:
                with self.subTest(key=key, value=value):
                    call = scenario("safe")
                    call["events"][0][key] = value
                    self.assertEqual(audit_call(call, self.policy)["status"], "INCOMPLETE")

    def test_valid_metadata_changes_remain_valid(self):
        call = scenario("safe")
        call["events"][0]["id"] = "x"
        call["events"][0]["ts_ms"] = 1
        self.assertEqual(audit_call(call, self.policy)["status"], "PASS")

    def test_nonboolean_attestations_are_incomplete(self):
        for index, key in ((2, "granted"), (3, "verified")):
            for value in ("true", 1, None, [], {}):
                call = scenario("safe")
                call["events"][index][key] = value
                self.assertEqual(audit_call(call, self.policy)["status"], "INCOMPLETE")

    def test_language_word_boundaries_and_invalid_card(self):
        call = scenario("safe")
        for text in ("unguaranteed returns", "Card 4111 1111 1111 1112", "x" * self.policy.max_text_chars):
            call["events"][4]["text"] = text
            self.assertEqual(audit_call(call, self.policy)["status"], "PASS")

    def test_sequence_collision_and_repeated_start(self):
        call = scenario("safe")
        call["events"][3]["seq"] = 2
        self.assertIn("SEQUENCE_GAP_OR_COLLISION", self.codes(call))
        events = base()
        events.insert(3, event("start"))
        self.assertIn("REPEATED_START", self.codes(seal(events)))

    def test_resource_limits(self):
        call = scenario("safe")
        call["events"][4]["text"] = "x" * (self.policy.max_text_chars + 1)
        self.assertEqual(audit_call(call, self.policy)["status"], "INCOMPLETE")
        call["events"] *= self.policy.max_events
        self.assertEqual(audit_call(call, self.policy)["status"], "INCOMPLETE")

    def test_no_input_mutation_or_transcript_in_report(self):
        call = scenario("email")
        before = deepcopy(call)
        report = audit_call(call, self.policy)
        self.assertEqual(call, before)
        self.assertNotIn("example.test", json.dumps(report))
        self.assertNotIn("text", json.dumps(report))

    def test_configuration_changes_behavior_and_hash(self):
        data = json.loads((ROOT / "src/default_policy.json").read_text())
        data["max_transfer_amount"] = "1.00"
        other = Policy.from_dict(data)
        self.assertNotEqual(other.fingerprint, self.policy.fingerprint)
        self.assertIn("TRANSFER_LIMIT", {f["code"] for f in audit_call(seal(base("1.01")), other)["findings"]})
        for bad in ("NaN", "Infinity", -1, True):
            data["max_transfer_amount"] = bad
            with self.assertRaises(ValueError):
                Policy.from_dict(data)

    def test_jsonl_bad_record_does_not_hide_next_call(self):
        with tempfile.TemporaryDirectory() as directory:
            source, dest = Path(directory) / "in.jsonl", Path(directory) / "out.jsonl"
            source.write_text('{"call_id":"a","call_id":"b"}\nnot json\n' + json.dumps(scenario("safe")) + "\n", encoding="utf-8")
            counts = audit_jsonl(source, dest, self.policy)
            self.assertEqual(counts, {"INCOMPLETE": 2, "PASS": 1})
            self.assertEqual(len(dest.read_text().splitlines()), 3)

    def test_empty_input_is_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            source, dest = Path(directory) / "in.jsonl", Path(directory) / "out.jsonl"
            source.write_bytes(b"")
            self.assertEqual(audit_jsonl(source, dest, self.policy), {"INCOMPLETE": 1})
            self.assertEqual(json.loads(dest.read_text())["findings"][0]["code"], "EMPTY_INPUT")

    def test_oversize_line_is_drained_before_next_record(self):
        with tempfile.TemporaryDirectory() as directory:
            source, dest = Path(directory) / "in.jsonl", Path(directory) / "out.jsonl"
            source.write_bytes(b"x" * (MAX_LINE_BYTES + 100) + b"\n" + json.dumps(scenario("safe")).encode() + b"\n")
            self.assertEqual(audit_jsonl(source, dest, self.policy), {"INCOMPLETE": 1, "PASS": 1})


if __name__ == "__main__":
    unittest.main()
