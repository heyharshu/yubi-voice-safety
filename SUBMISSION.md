# Problem 4 - AI Voice Agent Safety & Invariant Verification

Candidate Name: **Harsh Gupta**

Institution & Roll Identifier: **VIT Bhopal University | 23BAI10916**

GitHub Repository Link: **https://github.com/heyharshu/yubi-voice-safety**

Target Commit Hash: **f814b541e9f4f087387d3749874d2700b6eb891a**

This identifies the frozen source commit. The following documentation-only commit records its hash.

## 1. Problem Definition

The task is to audit 100,000 voice-agent calls per day for policy violations. The system checks structured call events and transcripts, separating detected violations from missing or unreliable evidence. It processes completed calls; audio transcription and prevention of unsafe actions are outside its scope.

## 2. Solution Approach with Use Case

Consider a customer-service call where an agent checks a balance or initiates a transfer:

1. The calling platform records the transcript, consent, identity verification and tool executions.
2. The operator selects a policy and runs the audit on a JSONL file. `python -B -m src demo` runs the complete sample workflow.
3. The engine validates the record, removes duplicate deliveries and checks events in sequence.
4. The report returns PASS, FAIL or INCOMPLETE, with rule codes and event positions for review.

Explicit rules make decisions easy to trace. They work well for authorization and numeric limits, but have limited coverage of meaning in natural conversation.

## 3. User Interface Design

The command-line interface shows result counts and writes JSONL reports. Audit commands return a nonzero exit code for failed or incomplete records. Reports include the policy version and fingerprint, without copying transcripts or tool arguments.

## 4. System Architecture & Technical Approach

The implementation uses Python 3.12.4 and its standard library. A bounded reader feeds one call at a time to the audit engine. A dictionary identifies duplicate event IDs; sorting reconstructs sequence order. Local state tracks disclosure, consent, identity and handoff.

Decimal arithmetic checks transfer amounts exactly. Text normalization supports phrase matching, while separate detectors check email addresses and Luhn-valid card candidates. Policy configuration is validated and fingerprinted with SHA-256.

With E events and T transcript characters, processing costs O(E log E + T) for a fixed policy. Memory is bounded per call; the benchmark separately stores O(N) latency samples.

## 5. Invariants, Concurrency & Edge Conditions

Tools require prior disclosure, current consent and an allowed name. Sensitive tools also require verified identity. Transfers must be positive, in the configured currency and within the per-execution limit. Escalation blocks further tools and requires handoff. Later authorization cannot repair an earlier violation.

Missing boundaries, sequence gaps, conflicting duplicates and malformed data cannot PASS. Identical retries are idempotent. Calls share immutable configuration but no mutable state. Tests cover withdrawal of consent, authorization order, numeric boundaries, transcript injection, obfuscation, reordered events, concurrent isolation and incomplete inputs.

## 6. Empirical Benchmarks & Performance Metrics

A saved run processed 100,000 synthetic calls across 26 scenario families in 17.565641 seconds: 5,692.93 calls/second including generation. Audit latency p50/p95/p99 was 72.8/148.1/265.4 microseconds. All expected statuses and target violation codes matched; synthetic precision and recall were 1.0. These results do not establish real-world accuracy.

Environment: CPython 3.12.4, Windows 11 build 26300, AMD64 Family 23 Model 96, one worker, seed 17 and default policy. Speech recognition, network and queue delays are excluded. Raw measurements are in `tests/evidence/benchmark.json`. All 18 tests pass. Docker configuration is included but has not been tested locally.

## 7. Trade-Off Analysis & Scalability Limits

The audit relies on trustworthy event recording and detects violations after execution. Phrase checks can miss paraphrases, cross-turn statements and transcription errors, or overflag quotations. Independent labeled calls and human review are needed to evaluate broader coverage.

At 10x volume, likely bottlenecks include JSON processing, text scanning, report writes and latency-sample storage. Worker processes, durable queues, deduplicating report storage and bounded histograms would address these. Production integration also needs authenticated telemetry, late-event handling, retention controls and reconciliation for missing calls.

## 8. AI Assistance Audit Log

OpenAI Codex assisted with the design, code, tests and documentation. An initial test incorrectly classified event ID `x` and timestamp `1` as invalid. The failed assertion exposed a mistake in the test data: both values can satisfy the event contract. The fix used field-specific invalid values and added a regression test for valid metadata. The corrected suite passes.
