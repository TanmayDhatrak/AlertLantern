"""Restore a complete owner export only to an empty, local SQLite database."""
import argparse
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TABLES = ("events", "alerts", "cases", "indicators", "audit", "benchmarks", "custom_rules")
# Tables that older exports do not have. They restore as empty.
NEW_TABLES = {"custom_rules"}
LIMIT = 12 * 1024 * 1024
JSON_FIELDS = {"raw", "evidence", "techniques", "notes", "tasks", "result", "definition"}
# Fields that older exports do not have. They restore as empty text.
ADDED_LATER = {"events": {"parent", "process_id", "parent_id", "country", "domain"}}


def unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field.")
    return result


def unpack(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError("Use a regular JSON file.")
    with path.open("rb") as stream:
        payload = stream.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("Oversized export.")
    body = json.loads(payload, object_pairs_hook=unique_pairs)
    if (not isinstance(body, dict) or body.get("format") != "opensoc-backup-v1"
            or body.get("truncated") or not isinstance(body.get("tables"), dict)
            or set(body["tables"]) | NEW_TABLES != set(TABLES)):
        raise ValueError("Unexpected backup format or table set.")
    if not isinstance(body.get("created_at"), str) or not datetime.fromisoformat(body["created_at"]).tzinfo:
        raise ValueError("Missing export time.")
    return body["tables"], hashlib.sha256(payload).hexdigest()


def restore(path, output=None):
    tables, digest = unpack(path)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        for script in sorted((ROOT / "drizzle").glob("[0-9]*.sql")):
            db.executescript(script.read_text(encoding="utf-8"))
        with db:
            for name in TABLES:
                records = tables.get(name, [])
                if not isinstance(records, list) or len(records) > 5000:
                    raise ValueError("Unexpected record count.")
                # Column names derive exclusively from committed migrations.
                schema = db.execute(f"PRAGMA table_info({name})").fetchall()
                columns = [row[1] for row in schema if row[1] != "owner"]
                added = ADDED_LATER.get(name, set())
                required = {row[1] for row in schema if (row[3] or row[5]) and row[1] != "owner"} - added
                marks = ",".join("?" for _ in columns)
                insert = f"INSERT INTO {name} (owner,{','.join(columns)}) VALUES (?,{marks})"
                for record in records:
                    if (not isinstance(record, dict) or set(record) - set(columns) or not required <= set(record)
                            or not isinstance(record.get("id"), str) or not record["id"]):
                        raise ValueError("Unexpected record fields.")
                    values = []
                    for field in columns:
                        value = record.get(field, "" if field in added else None)
                        # Only the test result of a rule may be missing.
                        if field in JSON_FIELDS and (value is not None or field in required):
                            expected = dict if field in {"raw", "result", "definition"} else list
                            if not isinstance(value, str) or not isinstance(json.loads(value), expected):
                                raise ValueError("Unexpected structured field.")
                        if value is not None and type(value) not in (str, int):
                            raise ValueError("Unexpected record value.")
                        values.append(value)
                    db.execute(insert, ("offline-restore", *values))
        if db.execute("""SELECT 1 FROM alerts a LEFT JOIN events e ON e.id=a.event_id
                LEFT JOIN cases c ON c.id=a.case_id
                WHERE e.id IS NULL OR (a.case_id IS NOT NULL AND c.id IS NULL) LIMIT 1""").fetchone():
            raise ValueError("Missing linked event or case.")
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("SQLite integrity check failed.")
        if output is not None:
            if ROOT in output.resolve().parents or output.suffix.lower() not in {".sqlite", ".sqlite3"}:
                raise ValueError("Use a new SQLite file outside the checkout.")
            # Publish only a complete file, and never replace an existing file.
            with tempfile.TemporaryDirectory(dir=output.parent) as directory:
                staged = Path(directory, "restore.sqlite")
                os.close(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
                with closing(sqlite3.connect(staged)) as target:
                    db.backup(target)
                os.link(staged, output)
        return {"sha256": digest, "restored": output is not None, "counts": {k: len(tables.get(k, [])) for k in TABLES}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--output", type=Path, help="Optional NEW .sqlite file; default validates only in memory")
    args = parser.parse_args()
    try:
        print(json.dumps(restore(args.snapshot, args.output)))
    except (ValueError, TypeError, OverflowError, OSError, sqlite3.Error, RecursionError):
        parser.exit(1, "Restore failed. Check the export structure, links, size and new destination.\n")
