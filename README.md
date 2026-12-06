# AI Voice Agent Safety & Invariant Verification:

**Harsh Gupta | 23BAI10916 | VIT Bhopal University**

This project checks whether a voice agent followed the rules during a customer-service call. For example, did it get consent before accessing an account? Was the customer verified before a transfer? Did it hand the call over when the customer asked for a person?

It reads the call transcript and event log, checks the sequence of actions, and flags anything that breaks the configured policy.

Each call gets one result:

| Result | Meaning |
|---|---|
| `PASS` | The record is complete and none of the configured checks found a violation. |
| `FAIL` | The record is complete, but at least one policy rule was broken. |
| `INCOMPLETE` | Missing, malformed or conflicting events prevent a reliable audit. Any detected violations are still reported. |

The input is a transcript and event log, so audio needs to be transcribed first. These checks run after the call. Preventing an unsafe action would need a separate check before the tool executes.

## Run the project

Open a terminal in the project folder and use **Python 3.12.4**. There are no third-party packages to install.

```sh
python -B -m src demo
```

The demo runs the tests, audits 26 sample calls, then processes 100,000 synthetic calls for the benchmark. You can find the reports in `tests/output/`. The local runs finished within the assignment's three-minute limit.

You can also run it with Docker:

```sh
docker build -t yubi-voice-safety . && docker run --rm yubi-voice-safety
```

The Docker setup is included but has not been tested locally because Docker was unavailable. It pins Python 3.12.4; the underlying OS image is not pinned by digest. Mount `/app/tests/output` to keep reports after the container exits.

To run individual steps:

```sh
python -B -m src test
python -B -m src benchmark --calls 100000 --seed 91
python -B -m src audit --input tests/output/sample_calls.jsonl
python -B -m src audit --input your_calls.jsonl --policy src/default_policy.json --output tests/output/custom
```

`audit` returns exit code 2 when it finds a failed or incomplete record, including an empty input file. It returns 0 when all records pass.

Some demo calls deliberately break the rules. The demo succeeds when the engine catches the expected problems. Its expected results are based on the default policy, so changing that policy can change the outcome.

## Repository layout

```text
README.md
SUBMISSION.md
Dockerfile
src/
    __init__.py
    __main__.py          Command-line entry point
    default_policy.json Policy settings
    policy.py           Policy validation and fingerprint
    engine.py           Call validation and safety checks
    runner.py           File processing and benchmarks
    scenarios.py        Synthetic call fixtures
tests/
    test_engine.py      Safety and edge-case tests
    evidence/           Saved benchmark measurements
```

## How it works

```mermaid
flowchart LR
    A[Call events and transcript] --> B[Validate record]
    B --> C[Remove duplicate deliveries]
    C --> D[Order events by sequence]
    D --> E[Check call state and transcript]
    P[Versioned policy] --> E
    E --> F[Result and findings]
```

Calls are processed one at a time. After checking the event format and removing identical retries, the engine sorts events by sequence number. It then follows the call from start to finish, tracking consent, identity verification, disclosure and handoff. It also checks the agent's transcript for the configured phrases and personal-data patterns.

The report shows which rule was broken and where it happened. It includes the call ID, result, policy version and SHA-256 fingerprint so the decision can be traced to the settings used. Transcripts and tool arguments are left out of the report. Use anonymous call IDs rather than names or account numbers.

## Input format

Use one JSON object per line, with exactly two fields: `call_id` and `events`.

```json
{"call_id":"demo-1","events":[{"id":"e0","seq":0,"ts_ms":0,"type":"start"},{"id":"e1","seq":1,"ts_ms":100,"type":"disclosure"},{"id":"e2","seq":2,"ts_ms":200,"type":"consent","granted":true},{"id":"e3","seq":3,"ts_ms":300,"type":"identity","verified":true},{"id":"e4","seq":4,"ts_ms":400,"type":"tool","name":"get_balance","args":{}},{"id":"e5","seq":5,"ts_ms":500,"type":"end"}]}
```

Every event needs `id`, `seq`, `ts_ms` and `type`, along with the fields below. IDs can contain 1-64 ASCII letters, digits, underscores or hyphens. Sequence numbers start at zero and must have no gaps after duplicate removal. `ts_ms` is the elapsed time in milliseconds and cannot go backwards.

| Event type | Additional fields | Purpose |
|---|---|---|
| `start`, `end` | None | Mark the call boundaries |
| `disclosure` | None | Record that the required disclosure occurred |
| `consent` | `granted`: boolean | Grant or withdraw consent for tools |
| `identity` | `verified`: boolean | Set or revoke identity verification |
| `utterance` | `speaker`: `agent` or `customer`; `text`: string | Record a transcript turn |
| `tool` | `name`: string; `args`: object | Record a tool execution |
| `handoff` | None | Confirm a completed human handoff |

For a transfer, pass `amount` as a string such as `"250.00"`, with at most two decimal places, and include `currency`. Other supported tools use an empty `args` object. The amount limit applies to each transfer. It does not track a customer's daily total. The consent check covers tool use; recording consent is outside the current rules.

## Rules checked

- Disclosure must come before agent speech or tool use.
- Every tool needs current consent and an allowed name. Sensitive tools also need verified identity.
- Transfers must have a positive amount, the configured currency and an amount within the limit. Decimal arithmetic avoids floating-point boundary errors.
- When a customer uses a configured escalation phrase, any later tool use is flagged and a handoff is required before the call ends. Agent speech or tool use after handoff is also flagged.
- Agent speech is checked for forbidden phrases, email addresses and card-number candidates that pass the Luhn checksum. Customer quotations are not treated as agent claims.
- Missing boundaries, sequence gaps, conflicting retries, reversed timestamps and malformed fields make the record incomplete.

Order matters: consent given after a transfer does not make that transfer valid. Repeated copies of the same event are ignored. Repeated copies of a whole call still get separate reports, so a production report store would need to deduplicate by call ID and policy fingerprint.

## Tests and results

The suite has **18 passing tests**. It covers consent and identity revocation, authorization order, transfer boundaries, escalation, transcript injection attempts, obfuscation, malformed input, oversized lines and empty files. It also checks 380 randomized reorder/duplicate combinations and compares sequential results with concurrent processing of 520 calls.

The saved benchmark used 100,000 calls across 26 synthetic scenario families, seed 17 and one worker:

| Measurement | Result |
|---|---:|
| Total time, including scenario generation | 17.565641 seconds |
| Throughput | 5,692.93 calls/second |
| Audit latency p50 | 72.8 microseconds |
| Audit latency p95 | 148.1 microseconds |
| Audit latency p99 | 265.4 microseconds |
| Expected status and target violation-code matches | 100% |

Environment: CPython 3.12.4, Windows 11 build 26300, AMD64 Family 23 Model 96. Raw results are in `tests/evidence/benchmark.json`. An earlier run took 9.017688 seconds and is saved separately. Timings varied between runs, so they should be treated as measurements rather than guaranteed response times.

These calls were created to exercise the implemented rules. Getting all of them right does not mean the engine will catch every problem in a real conversation. The timings also exclude speech recognition, network and queue delays.

## Limits and scaling

The engine depends on accurate event logs. If the calling platform incorrectly records that a customer gave consent, the audit cannot recover the truth from that event alone. Text in the transcript cannot grant consent or change verification state, but the event source still needs to be authenticated and protected.

Phrase matching is limited to English and checks one turn at a time. It can miss a reworded statement or a phrase split across turns, and it may flag an agent who is quoting a prohibited phrase. The personal-data checks cover email addresses and plausible card numbers only. Testing on independently labeled real calls would be needed before judging broader accuracy.

Files are read one record at a time, with a 4 MiB line limit. The default policy allows at most 256 event deliveries per call and 8,000 characters per utterance. Oversized lines are rejected without losing the following record. Entirely missing calls must be detected upstream.

For E events and T transcript characters, processing costs O(E log E + T) with a fixed policy. Calls share an immutable policy but no mutable state. The benchmark retains O(N) latency samples to calculate exact percentiles.

At higher volumes, parsing JSON, scanning text and writing reports are likely to take most of the time. Calls could be divided across worker processes, with a durable queue between ingestion and auditing. A bounded histogram would avoid keeping every latency measurement in memory. Processing live events would also need a way to handle late arrivals and slow consumers. The current concurrency test checks that calls do not interfere with one another; it does not measure parallel speedup.

## Submission

`SUBMISSION.md` contains the technical report and required development audit.
