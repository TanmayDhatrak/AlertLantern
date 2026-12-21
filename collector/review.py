"""Validate reviewed telemetry locally before it can be queued or sent."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

MAX_FILE = 16 * 1024 * 1024
MAX_EVENTS = 10_000
MAX_BATCH = 1_000_000
MAX_EVENT = 64 * 1024

_SECRET_KEY = re.compile(
    r"password|passwd|secret|authorization|api[_-]?key|token|cookie|private[_-]?key",
    re.I,
)
_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.I)
_ASSIGNMENT = re.compile(
    r"""((?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)""",
    re.I,
)


def redact_text(text: str) -> str:
    return _ASSIGNMENT.sub(r"\1[REDACTED]", _BEARER.sub("Bearer [REDACTED]", text))


def redact(value, depth=0):
    if depth > 8:
        raise ValueError("Event nesting exceeds the intake limit.")
    if isinstance(value, dict):
        if len(value) > 100:
            raise ValueError("Event contains more than 100 fields.")
        return {k: "[REDACTED]" if _SECRET_KEY.search(k) else redact(v, depth+1) for k, v in value.items()}
    if isinstance(value, list):
        if len(value) > 100:
            raise ValueError("Event array contains more than 100 items.")
        return [redact(item, depth+1) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def encode(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode("utf-8")


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field.")
    return result


def event_time(event: dict) -> datetime:
    when = event.get("timestamp") or event.get("@timestamp") or event.get("TimeCreated")
    if when is None:
        return datetime.max.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(when))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Use an ISO 8601 timestamp with UTC or a time zone offset.") from None


def prepare(event: dict, fallback: str) -> dict:
    if not isinstance(event, dict):
        raise ValueError("Expected a JSON object.")
    if not any(isinstance(event.get(k), (str, int)) and not isinstance(event[k], bool)
               and str(event[k]).strip() for k in (
                   "message", "Message", "description", "command", "CommandLine",
                   "command_line", "event_id", "EventID", "EventId")):
        raise ValueError("Expected a message, command or event ID.")
    key = event.get("idempotency_key", fallback)
    if not isinstance(key, str) or not key or key != key.strip() or len(key.encode()) > 200 or key != redact_text(key):
        raise ValueError("Use a stable, non-secret idempotency key up to 200 bytes.")
    clean = redact({**event, "idempotency_key": key})
    event_time(clean)
    if len(encode(clean)) > MAX_EVENT:
        raise ValueError("A single event exceeds 64 KiB.")
    return clean


def review(path: Path) -> list[dict]:
    with path.open("rb") as stream:
        return review_stream(stream)


def review_stream(stream: BinaryIO) -> list[dict]:
    """Parse the entire input first. A bad final line must prevent partial uploads."""
    raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError("Split the reviewed file into files of at most 16 MiB.")
    try:
        lines = raw.decode("utf-8-sig").split("\n")
    except UnicodeError:
        raise ValueError("Expected UTF-8 JSONL.") from None
    events = []
    keys = set()
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if len(events) >= MAX_EVENTS:
            raise ValueError("Split the reviewed file into files of at most 10,000 events.")
        try:
            if len(line) > MAX_EVENT:
                raise ValueError
            parsed = json.loads(line, object_pairs_hook=unique_object)
            digest = hashlib.sha256(f"{number}:{line.rstrip(chr(13))}".encode()).hexdigest()
            event = prepare(parsed, "collector-" + digest)
        except (ValueError, RecursionError, OverflowError):
            raise ValueError(f"Invalid event on line {number}. Check JSON, fields, timestamp and size.") from None
        key = event["idempotency_key"]
        if key in keys:
            raise ValueError(f"Duplicate idempotency key on line {number}.")
        keys.add(key)
        events.append(event)
    if not events:
        raise ValueError("No events in file.")
    # Get-WinEvent returns newest first. Correlation needs older events in prior batches.
    return sorted(events, key=event_time)


def batches(events: list[dict], size=25):
    if not 1 <= size <= 100:
        raise ValueError("Use 1 to 100 events per batch.")
    batch = []
    used = len(b'{"events":[]}')
    for event in events:
        increment = len(encode(event)) + 1
        if batch and (len(batch) == size or used + increment > MAX_BATCH):
            yield batch
            batch = []
            used = len(b'{"events":[]}')
        batch.append(event)
        used += increment
    if batch:
        yield batch


def summary(events: list[dict]) -> dict:
    """Only return aggregate counts, never event values or credentials."""
    return {
        "checked": len(events),
        "batches": sum(1 for _ in batches(events)),
        "with_timestamp": sum(bool(e.get("timestamp") or e.get("TimeCreated") or e.get("@timestamp")) for e in events),
        "with_event_id": sum(any(e.get(k) is not None for k in ("EventID", "EventId", "event_id")) for e in events),
        "with_host": sum(bool(e.get("host") or e.get("Computer")) for e in events),
        "with_user": sum(bool(e.get("user") or e.get("TargetUserName")) for e in events),
        "sent": 0,
    }


if __name__ == "__main__":
    # The Windows check-only path imports no HTTP client and has no file output.
    try:
        print(json.dumps(summary(review_stream(sys.stdin.buffer))))
    except (ValueError, OSError):
        sys.exit("Review failed. Check JSONL, timestamps and size limits.")
