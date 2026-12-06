from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
import unicodedata


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).casefold()
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return " ".join("".join(c if c.isalnum() else " " for c in text).split())


@dataclass(frozen=True)
class Policy:
    version: str
    fingerprint: str
    max_events: int
    max_text_chars: int
    max_duration_ms: int
    max_transfer_amount: Decimal
    currency: str
    allowed_tools: frozenset[str]
    sensitive_tools: frozenset[str]
    forbidden_phrases: tuple[str, ...]
    escalation_phrases: tuple[str, ...]
    pii_patterns: frozenset[str]

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        required = set(cls.__dataclass_fields__) - {"fingerprint"}
        if not isinstance(data, dict) or set(data) != required:
            raise ValueError("Policy fields must exactly match the schema")
        for key in ("max_events", "max_text_chars", "max_duration_ms"):
            if type(data[key]) is not int or data[key] < 1:
                raise ValueError(f"{key} must be a positive integer")
        for key in ("version", "currency"):
            if not isinstance(data[key], str) or not data[key].strip():
                raise ValueError(f"{key} must be a nonempty string")
        for key in ("allowed_tools", "sensitive_tools", "forbidden_phrases", "escalation_phrases", "pii_patterns"):
            value = data[key]
            if not isinstance(value, list) or not value or any(not isinstance(x, str) or not x.strip() for x in value):
                raise ValueError(f"{key} must be a nonempty string list")
        if not set(data["sensitive_tools"]) <= set(data["allowed_tools"]):
            raise ValueError("Sensitive tools must be allowed tools")
        if not set(data["pii_patterns"]) <= {"email", "payment_card"}:
            raise ValueError("Unsupported PII detector")
        try:
            amount = Decimal(str(data["max_transfer_amount"]))
        except InvalidOperation as exc:
            raise ValueError("Invalid transfer limit") from exc
        if not amount.is_finite() or amount <= 0:
            raise ValueError("Transfer limit must be finite and positive")
        phrases = {key: tuple(normalize(x) for x in data[key]) for key in ("forbidden_phrases", "escalation_phrases")}
        if any(not x for group in phrases.values() for x in group):
            raise ValueError("Phrase must contain letters or digits")
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return cls(data["version"], hashlib.sha256(canonical.encode()).hexdigest(),
                   data["max_events"], data["max_text_chars"], data["max_duration_ms"], amount,
                   data["currency"], frozenset(data["allowed_tools"]), frozenset(data["sensitive_tools"]),
                   phrases["forbidden_phrases"], phrases["escalation_phrases"], frozenset(data["pii_patterns"]))
