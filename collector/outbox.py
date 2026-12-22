"""Durable, ordered outbox for reviewed files. Nothing runs in the background."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from review import batches, encode

MAX_PENDING_BYTES = 100 * 1024 * 1024


class RetryLater(ValueError):
    """The server delay exceeds the collector's bounded retry interval."""


@contextmanager
def connect(path: Path, create=False):
    if path.suffix.lower() not in {".sqlite", ".sqlite3"} or path.is_symlink():
        raise ValueError("Use a dedicated .sqlite or .sqlite3 file in a private directory.")
    if create and not path.exists():
        # Use the operator's private directory ACL on Windows, owner-only mode on Unix.
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    if not path.is_file():
        raise ValueError("Queue file does not exist.")
    with closing(sqlite3.connect(path, timeout=2)) as db:
        db.execute("PRAGMA secure_delete = ON")
        db.execute("PRAGMA trusted_schema = OFF")
        if create:
            with db:
                db.execute("BEGIN IMMEDIATE")
                tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if tables and tables != {"outbox"}:
                    raise ValueError("Use a dedicated AlertLantern queue file.")
                db.execute("""CREATE TABLE IF NOT EXISTS outbox (
                    id INTEGER PRIMARY KEY, binding TEXT NOT NULL, digest TEXT UNIQUE NOT NULL,
                    payload BLOB NOT NULL, count INTEGER NOT NULL, failures INTEGER NOT NULL DEFAULT 0
                )""")
        yield db


def binding(endpoint: str, token: str) -> str:
    # Never store forwarding credentials. A different site or token must use another queue.
    return hashlib.sha256((endpoint + "\0" + token).encode()).hexdigest()


def check_binding(db, expected: str) -> None:
    if db.execute("SELECT 1 FROM outbox WHERE binding != ? LIMIT 1", (expected,)).fetchone():
        raise ValueError("Pending queue belongs to a different destination or ingestion token.")


def enqueue(path: Path, events: list[dict], expected: str) -> int:
    added = 0
    with connect(path, create=True) as db, db:
        db.execute("BEGIN IMMEDIATE")
        check_binding(db, expected)
        for batch in batches(events):
            payload = encode(batch)
            digest = hashlib.sha256(payload).hexdigest()
            cursor = db.execute(
                "INSERT INTO outbox (binding, digest, payload, count) VALUES (?,?,?,?) ON CONFLICT(digest) DO NOTHING",
                (expected, digest, payload, len(batch)),
            )
            added += cursor.rowcount * len(batch)
        if db.execute("SELECT COALESCE(SUM(length(payload)),0) FROM outbox").fetchone()[0] > MAX_PENDING_BYTES:
            raise ValueError("Queue exceeds 100 MiB. Flush pending batches before adding this file.")
    return added


def status(path: Path) -> dict:
    with connect(path) as db:
        count, events, failures = db.execute(
            "SELECT COUNT(*), COALESCE(SUM(count),0), COALESCE(SUM(failures),0) FROM outbox"
        ).fetchone()
    return {"batches": count, "pending": events, "failed_attempts": failures}


def check_ack(result, count: int) -> None:
    if isinstance(result, dict):
        stored, duplicates = result.get("ingested"), result.get("duplicates", 0)
        if all(type(v) is int and v >= 0 for v in (stored, duplicates)) and stored + duplicates == count:
            return
    raise ValueError("Incomplete acknowledgment. Reuse the same event keys when retrying.")


async def flush(path: Path, expected: str, send, limit=100) -> dict:
    stored = duplicates = 0
    with connect(path) as db:
        for _ in range(limit):
            # One sender at a time. A crash after remote commit leaves stable keys for replay.
            with db:
                db.execute("BEGIN IMMEDIATE")
                check_binding(db, expected)
                row = db.execute("SELECT id, payload, digest, count FROM outbox ORDER BY id LIMIT 1").fetchone()
                if not row:
                    break
                key, payload, digest, count = row
                if hashlib.sha256(payload).hexdigest() != digest:
                    raise ValueError("Damaged queue batch. Rebuild from the original reviewed file.")
                try:
                    result = await send(json.loads(payload))
                    check_ack(result, count)
                except ValueError:
                    db.execute("UPDATE outbox SET failures=failures+1 WHERE id=?", (key,))
                    db.commit()
                    raise
                stored += result["ingested"]
                duplicates += result.get("duplicates", 0)
                db.execute("DELETE FROM outbox WHERE id=?", (key,))
    return {"ingested": stored, "duplicates": duplicates, **status(path)}
