"""Drain already-reviewed FIFO batches with explicit limits and backpressure."""
import argparse
import asyncio
from pathlib import Path
import sqlite3
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
import outbox


async def drain(path, binding, send, batch_limit, per_minute, pause=asyncio.sleep):
    if not (1 <= per_minute <= 120 and 1 <= batch_limit <= 1000):
        raise ValueError("Set 1–120 batches per minute and a 1–1,000 batch limit.")
    # Never follow a queue indefinitely. Consume at most the initial depth.
    depth = min(batch_limit, outbox.status(path)["batches"])
    sent = duplicates = 0
    for index in range(depth):
        if index:
            await pause(60 / per_minute)
        # Existing outbox handles binding, byte limits and exact acknowledgement.
        # Exit on a persistent failure. Leave that batch in front for safe replay.
        result = await outbox.flush(path, binding, send, limit=1)
        sent += result["ingested"]
        duplicates += result["duplicates"]
        if not result["pending"]:
            break
    return {"ingested": sent, "duplicates": duplicates, **outbox.status(path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("--per-minute", type=int, default=60, help="Nominal batch rate, 1–120")
    parser.add_argument("--max-batches", type=int, default=100, help="Maximum batches per run, 1–1000")
    parser.add_argument("--send-reviewed", action="store_true", help="Transmit the previously reviewed queue")
    args = parser.parse_args()
    try:
        if not args.send_reviewed:
            print(json.dumps(outbox.status(args.queue)))
            return
        from app import destination, forward, upstream_headers
        binding = outbox.binding(destination(), upstream_headers()["Authorization"])
        print(json.dumps(asyncio.run(drain(args.queue, binding, forward, args.max_batches, args.per_minute))))
    except outbox.RetryLater:
        parser.exit(1, "Server requested a delay above 60 seconds. The batch remains queued. Retry later.\n")
    except (OSError, ValueError, sqlite3.Error):
        parser.exit(1, "Cannot deliver queue. Check credentials, queue status, endpoint and limits before retrying.\n")


if __name__ == "__main__":
    main()
