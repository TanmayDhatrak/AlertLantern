"""Loopback-only AlertLantern collector. Secrets come from process environment."""
from __future__ import annotations
import argparse
import asyncio
import hmac
import json
import math
import os
import re
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse
import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

import outbox
from review import MAX_BATCH, batches, encode, event_time, prepare, review, summary

app = FastAPI(title="AlertLantern Collector", version="2.2.0")

def destination() -> str:
    value = os.getenv("SOC_URL", "").rstrip("/")
    try:
        parsed = urlparse(value)
        valid_port = parsed.port is None or parsed.port > 0
    except ValueError:
        raise ValueError("SOC_URL must use a valid hostname and port.") from None
    local = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if (not parsed.hostname or not valid_port or parsed.username is not None or parsed.params
            or parsed.path or any(c.isspace() or c in "?#\\" for c in value)):
        raise ValueError("SOC_URL must be a site origin without credentials, query, or path.")
    if parsed.scheme != "https" and not (local and parsed.scheme == "http"):
        raise ValueError("SOC_URL requires HTTPS except for a loopback development server.")
    return value + "/api/ingest"

def upstream_headers() -> dict[str, str]:
    token = os.getenv("SOC_INGEST_TOKEN", "")
    if not re.fullmatch(r"osc_[A-Za-z0-9_-]+", token):
        raise ValueError("Set SOC_INGEST_TOKEN to an ingestion-only token from Settings.")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if bearer := os.getenv("SOC_SITE_BEARER"):
        if not bearer.isascii() or not bearer.isprintable() or any(c.isspace() for c in bearer):
            raise ValueError("Check the private site service credential.")
        headers["OAI-Sites-Authorization"] = f"Bearer {bearer}"
    return headers

class EventBatch(BaseModel):
    events: list[dict] = Field(min_length=1, max_length=100)

# The SOC rate limiter uses one-minute windows, so a valid delay never needs to exceed 60 seconds.
MAX_RETRY_AFTER = 60
RETRYABLE = {429, 502, 503, 504}
SERVER_DELAYED = {429, 503}

def _now() -> datetime:
    return datetime.now(timezone.utc)

async def _pause(seconds: float) -> None:
    await asyncio.sleep(seconds)

def retry_after(value: str | None) -> float | None:
    """Return the server-requested delay in seconds, or None when the header is absent or malformed."""
    if value is None:
        return None
    value = value.strip()
    if value.isascii() and value.isdigit():
        # Keep the full value: strip leading zeros, and treat any remaining long number as unbounded.
        digits = value.lstrip("0") or "0"
        return float(int(digits)) if len(digits) <= 15 else math.inf
    if not value or len(value) > 64:
        return None
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when is None or when.tzinfo is None:
        return None
    return max(0.0, math.ceil((when - _now()).total_seconds()))

async def forward(events: list[dict], transport=None) -> dict:
    if not 1 <= len(events) <= 100:
        raise ValueError("Use 1 to 100 events per batch.")
    payload = encode({"events": events})
    if len(payload) > MAX_BATCH:
        raise ValueError("Batch must be smaller than 1 MB.")
    endpoint, headers = destination(), upstream_headers()
    async with httpx.AsyncClient(timeout=20, follow_redirects=False, transport=transport, trust_env=False) as client:
        for attempt in range(3):
            try:
                result = await client.post(endpoint, headers=headers, content=payload)
            except httpx.TransportError:
                if attempt == 2:
                    raise ValueError("SOC endpoint could not be reached; batch was not acknowledged.") from None
                await _pause(2 ** attempt)
                continue
            if result.status_code in RETRYABLE and attempt < 2:
                delay = 2 ** attempt
                requested = retry_after(result.headers.get("Retry-After")) if result.status_code in SERVER_DELAYED else None
                if requested is not None:
                    if requested > MAX_RETRY_AFTER:
                        raise outbox.RetryLater(f"SOC asked to wait more than {MAX_RETRY_AFTER} seconds. Batch was not acknowledged. Retry later.")
                    # Never retry earlier than the server allows, nor faster than the existing backoff.
                    delay = max(delay, requested)
                await _pause(delay)
                continue
            if not result.is_success:
                raise ValueError(f"SOC returned HTTP {result.status_code}; check site access and ingestion credentials.")
            try:
                ack = result.json()
            except (ValueError, RecursionError):
                raise ValueError("SOC did not return a valid acknowledgment.") from None
            outbox.check_ack(ack, len(events))
            return ack
    raise ValueError("SOC did not acknowledge the batch.")

@app.get("/health")
def health():
    return {"service": "alertlantern-collector", "version": "2.2.0", "configured": bool(os.getenv("SOC_URL") and os.getenv("SOC_INGEST_TOKEN") and os.getenv("COLLECTOR_LOCAL_TOKEN"))}

@app.post("/events")
async def events(batch: EventBatch, request: Request, authorization: str = Header(default="")):
    expected = os.getenv("COLLECTOR_LOCAL_TOKEN", "")
    if not expected or not hmac.compare_digest(authorization.encode(), f"Bearer {expected}".encode()):
        raise HTTPException(401, "A collector-local bearer token is required.")
    if request.client is None or request.client.host not in {"127.0.0.1", "::1"}:
        raise HTTPException(403, "Collector accepts loopback clients only.")
    try:
        reviewed = [prepare(event, "collector-" + uuid.uuid4().hex) for event in batch.events]
        if len({e["idempotency_key"] for e in reviewed}) != len(reviewed):
            raise ValueError
        if len(encode({"events": reviewed})) > MAX_BATCH:
            raise ValueError
    except (ValueError, OverflowError, RecursionError):
        raise HTTPException(400, "Invalid event, duplicate key or oversized batch.") from None
    try:
        return await forward(sorted(reviewed, key=event_time))
    except ValueError as exc:
        raise HTTPException(502, str(exc)) from None

async def send_file(path: Path, batch_size=25) -> dict:
    stored = duplicates = 0
    for batch in batches(review(path), batch_size):
        result = await forward(batch)
        stored += result["ingested"]
        duplicates += result.get("duplicates", 0)
    return {"ingested": stored, "duplicates": duplicates}


async def cli(argv=None) -> dict:
    parser = argparse.ArgumentParser(description="Check, queue or send reviewed AlertLantern JSONL.")
    parser.add_argument("file", type=Path, nargs="?", help="Reviewed file. Without --check or --queue, send directly.")
    parser.add_argument("--queue", type=Path, help="Dedicated local SQLite queue. Adding a file does not transmit it.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Validate locally. No queue or network.")
    mode.add_argument("--status", action="store_true", help="Count pending events without sending.")
    mode.add_argument("--flush", action="store_true", help="Send up to 100 pending batches in order.")
    args = parser.parse_args(argv)
    if args.check:
        if not args.file or args.queue:
            parser.error("--check requires a file and cannot use --queue.")
        return summary(review(args.file))
    if args.status or args.flush:
        if not args.queue or args.file:
            parser.error("--status and --flush require --queue without an input file.")
        if args.status:
            return outbox.status(args.queue)
        expected = outbox.binding(destination(), upstream_headers()["Authorization"])
        return await outbox.flush(args.queue, expected, forward)
    if not args.file:
        parser.error("Provide a reviewed JSONL file or use --queue with --flush or --status.")
    if args.queue:
        reviewed = review(args.file)
        expected = outbox.binding(destination(), upstream_headers()["Authorization"])
        added = outbox.enqueue(args.queue, reviewed, expected)
        return {"queued": added, "sent": 0, **outbox.status(args.queue)}
    return await send_file(args.file)

if __name__ == "__main__":
    try:
        print(json.dumps(asyncio.run(cli())))
    except (OSError, sqlite3.Error):
        sys.exit("Cannot access the file or queue. Check the path, disk space and permissions.")
    except ValueError as error:
        sys.exit(str(error))
