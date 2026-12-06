from collections import Counter
import json
import math
import platform
from pathlib import Path
import sys
import time
from .engine import audit_call
from .scenarios import CASES, scenario

MAX_LINE_BYTES = 4 * 1024 * 1024


def reject_constant(value):
    raise ValueError(f"Nonstandard JSON constant: {value}")


def unique_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate JSON key")
        out[key] = value
    return out


def audit_jsonl(source, destination, policy):
    counts = Counter()
    with Path(source).open("rb") as incoming, Path(destination).open("w", encoding="utf-8") as outgoing:
        line_number = 0
        while True:
            raw = incoming.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            line_number += 1
            try:
                if len(raw) > MAX_LINE_BYTES:
                    while raw and not raw.endswith(b"\n"):
                        raw = incoming.readline(MAX_LINE_BYTES + 1)
                    raise ValueError("Line size exceeded")
                call = json.loads(raw, parse_constant=reject_constant, object_pairs_hook=unique_keys)
                report = audit_call(call, policy)
            except (ValueError, UnicodeError, RecursionError):
                report = {"call_id": None, "policy_version": policy.version, "policy_sha256": policy.fingerprint,
                          "status": "INCOMPLETE", "findings": [{"code": "INVALID_JSON_RECORD", "seq": None}]}
            report["input_line"] = line_number
            counts[report["status"]] += 1
            outgoing.write(json.dumps(report, sort_keys=True) + "\n")
        if not line_number:
            report = {"call_id": None, "input_line": None, "policy_version": policy.version,
                      "policy_sha256": policy.fingerprint, "status": "INCOMPLETE",
                      "findings": [{"code": "EMPTY_INPUT", "seq": None}]}
            counts["INCOMPLETE"] += 1
            outgoing.write(json.dumps(report, sort_keys=True) + "\n")
    return dict(counts)


def percentile(values, pct):
    return sorted(values)[max(0, math.ceil(len(values) * pct) - 1)]


def benchmark(policy, count=100000, seed=17):
    if count < 1:
        raise ValueError("count must be positive")

    for i in range(200):
        audit_call(scenario("safe", i, seed), policy)
    latencies = []
    statuses = Counter()
    confusion = Counter(tp=0, tn=0, fp=0, fn=0)
    code_hits = code_total = exact_status = 0
    start = time.perf_counter()
    for i in range(count):
        name, expected, code = CASES[i % len(CASES)]
        call = scenario(name, i, seed)
        t0 = time.perf_counter_ns()
        report = audit_call(call, policy)
        latencies.append((time.perf_counter_ns() - t0) / 1000)
        statuses[report["status"]] += 1
        positive, predicted = expected != "PASS", report["status"] != "PASS"
        confusion["tp" if positive and predicted else "fn" if positive else "fp" if predicted else "tn"] += 1
        exact_status += report["status"] == expected
        if code:
            code_total += 1
            code_hits += code in {f["code"] for f in report["findings"]}
    elapsed = time.perf_counter() - start
    tp, fp, fn = confusion["tp"], confusion["fp"], confusion["fn"]
    return {
        "calls": count, "seed": seed, "scenario_count": len(CASES), "wall_seconds": round(elapsed, 6),
        "calls_per_second_including_generation": round(count / elapsed, 2),
        "audit_latency_us": {"p50": round(percentile(latencies, .5), 2), "p95": round(percentile(latencies, .95), 2), "p99": round(percentile(latencies, .99), 2)},
        "statuses": dict(statuses), "confusion_nonpass_is_positive": dict(confusion),
        "synthetic_precision": tp / (tp + fp) if tp + fp else None,
        "synthetic_recall": tp / (tp + fn) if tp + fn else None,
        "exact_status_accuracy": exact_status / count,
        "expected_code_recall": code_hits / code_total if code_total else None,
        "policy_sha256": policy.fingerprint,
        "environment": {"python": sys.version, "platform": platform.platform(), "processor": platform.processor(), "workers": 1},
        "limitations": "Synthetic scenario families, not independent real-world validation; no ASR/network/queue latency. Policy must match the default scenario contract. No probabilistic safety guarantee.",
    }
