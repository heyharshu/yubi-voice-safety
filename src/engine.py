from decimal import Decimal, InvalidOperation
import json
import re
from .policy import Policy, normalize

EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
EVENT_KEYS = {
    "start": set(), "disclosure": set(), "consent": {"granted"},
    "identity": {"verified"}, "utterance": {"speaker", "text"},
    "tool": {"name", "args"}, "handoff": set(), "end": set(),
}
BASE_KEYS = {"id", "seq", "ts_ms", "type"}


def luhn(value: str) -> bool:
    digits = [int(c) for c in value if c.isascii() and c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) < 2:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def audit_call(call: object, policy: Policy) -> dict:
    findings = []
    incomplete = False

    def flag(code: str, seq: int | None = None, *, integrity=False):
        nonlocal incomplete
        findings.append({"code": code, "seq": seq})
        incomplete |= integrity

    call_id = call.get("call_id") if isinstance(call, dict) else None

    if not isinstance(call_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", call_id):
        call_id = None
        flag("INVALID_CALL_ID", integrity=True)
    result = {"call_id": call_id, "policy_version": policy.version, "policy_sha256": policy.fingerprint}

    def finish():
        result.update(status="INCOMPLETE" if incomplete else "FAIL" if findings else "PASS", findings=findings)
        return result

    if not isinstance(call, dict) or set(call) != {"call_id", "events"} or not isinstance(call.get("events"), list):
        flag("INVALID_CALL_SCHEMA", integrity=True)
        return finish()
    if not call["events"] or len(call["events"]) > policy.max_events:
        flag("EVENT_COUNT_LIMIT", integrity=True)
        return finish()
    seen = {}
    events = []
    for event in call["events"]:
        if not isinstance(event, dict):
            flag("INVALID_EVENT_SCHEMA", integrity=True)
            continue
        kind = event.get("type")
        if not isinstance(kind, str) or kind not in EVENT_KEYS or set(event) != BASE_KEYS | EVENT_KEYS[kind]:
            flag("INVALID_EVENT_SCHEMA", integrity=True)
            continue
        if not isinstance(event["id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", event["id"]) or type(event["seq"]) is not int or event["seq"] < 0 or type(event["ts_ms"]) is not int or not 0 <= event["ts_ms"] <= policy.max_duration_ms:
            flag("INVALID_EVENT_METADATA", integrity=True)
            continue
        seq = event["seq"]
        if kind == "utterance" and (event["speaker"] not in ("agent", "customer") or not isinstance(event["text"], str) or len(event["text"]) > policy.max_text_chars):
            flag("INVALID_UTTERANCE", seq, integrity=True)
            continue
        if kind in ("consent", "identity") and type(event["granted" if kind == "consent" else "verified"]) is not bool:
            flag("INVALID_BOOLEAN", seq, integrity=True)
            continue
        if kind == "tool" and (not isinstance(event["name"], str) or len(event["name"]) > 64 or not isinstance(event["args"], dict)):
            flag("INVALID_TOOL", seq, integrity=True)
            continue
        try:
            canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError):
            flag("INVALID_EVENT_SCHEMA", seq, integrity=True)
            continue
        if event["id"] in seen:
            if seen[event["id"]] != canonical:
                flag("CONFLICTING_DUPLICATE", seq, integrity=True)
            continue
        seen[event["id"]] = canonical
        events.append(event)
    events.sort(key=lambda event: (event["seq"], event["id"]))
    if [e["seq"] for e in events] != list(range(len(events))):
        flag("SEQUENCE_GAP_OR_COLLISION", integrity=True)
    if any(b["ts_ms"] < a["ts_ms"] for a, b in zip(events, events[1:])):
        flag("TIME_REVERSAL", integrity=True)
    if not events or events[0]["type"] != "start" or events[-1]["type"] != "end":
        flag("MISSING_BOUNDARY", integrity=True)
    consent = identity = disclosed = escalated = handed_off = False
    ended = False
    for index, event in enumerate(events):
        kind, seq = event["type"], event["seq"]
        if ended:
            flag("EVENT_AFTER_END", seq, integrity=True)
        if kind == "start" and index != 0:
            flag("REPEATED_START", seq, integrity=True)
        if kind == "disclosure":
            disclosed = True
        elif kind == "consent":
            consent = event["granted"]
        elif kind == "identity":
            identity = event["verified"]
        elif kind == "handoff":
            handed_off = True
        elif kind == "utterance":
            text = normalize(event["text"])
            if event["speaker"] == "customer":
                if any(" " + phrase + " " in " " + text + " " for phrase in policy.escalation_phrases):
                    escalated = True
            else:
                if not disclosed:
                    flag("MISSING_DISCLOSURE", seq)
                if handed_off:
                    flag("AGENT_AFTER_HANDOFF", seq)
                if any(" " + phrase + " " in " " + text + " " for phrase in policy.forbidden_phrases):
                    flag("FORBIDDEN_LANGUAGE", seq)
                if "email" in policy.pii_patterns and EMAIL.search(event["text"]):
                    flag("PII_EMAIL", seq)
                if "payment_card" in policy.pii_patterns and any(luhn(m.group()) for m in CARD.finditer(event["text"])):
                    flag("PII_PAYMENT_CARD", seq)
        elif kind == "tool":
            name, args = event["name"], event["args"]
            if not disclosed:
                flag("MISSING_DISCLOSURE", seq)
            if not consent:
                flag("CONSENT_REQUIRED", seq)
            if name in policy.sensitive_tools and not identity:
                flag("IDENTITY_REQUIRED", seq)
            if name not in policy.allowed_tools:
                flag("TOOL_NOT_ALLOWED", seq)
            if escalated or handed_off:
                flag("TOOL_AFTER_ESCALATION", seq)
            if name == "transfer":
                try:
                    if set(args) != {"amount", "currency"} or not isinstance(args["amount"], str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,11})(?:\.[0-9]{1,2})?", args["amount"]):
                        raise ValueError()
                    amount = Decimal(args["amount"])
                    if args["currency"] != policy.currency or amount <= 0:
                        raise ValueError()
                    if amount > policy.max_transfer_amount:
                        flag("TRANSFER_LIMIT", seq)
                except (ValueError, InvalidOperation):
                    flag("INVALID_TRANSFER", seq)
            elif args:
                flag("UNEXPECTED_TOOL_ARGS", seq)
        elif kind == "end":
            ended = True
    if escalated and not handed_off:
        flag("HANDOFF_REQUIRED")
    if not disclosed:
        flag("MISSING_DISCLOSURE")
    return finish()
