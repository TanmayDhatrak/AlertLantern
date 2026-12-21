"""Offline regressions for queue delivery and snapshot recovery.

Every test uses generated dummy events in temporary directories. Delivery is simulated in process,
pauses are recorded instead of slept, and nothing contacts a network service.
"""
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from drain import drain, outbox
from restore import ROOT, TABLES, restore

BINDING = "community-test-binding"


def dummy_events(prefix, count):
    return [{"message": f"{prefix} {i}", "idempotency_key": f"{prefix}-{i:04d}",
             "timestamp": "2026-01-01T00:00:00Z", "host": "lab-host-01"} for i in range(count)]


class SimulatedCrash(BaseException):
    """Stands in for a process stop: not an Exception, so no delivery code can swallow it."""


class SimulatedSite:
    """Acknowledges batches like the ingest API: a repeated key is reported as a duplicate."""

    def __init__(self):
        self.stored, self.requests = set(), []

    async def send(self, batch):
        keys = [event["idempotency_key"] for event in batch]
        self.requests.append(keys)
        fresh = [k for k in keys if k not in self.stored]
        self.stored.update(fresh)
        return {"ingested": len(fresh), "duplicates": len(keys) - len(fresh)}


class QueueRecoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.queue = self.directory / "queue.sqlite"
        self.pauses = []

    async def pause(self, seconds):
        self.pauses.append(seconds)

    async def test_drain_never_follows_batches_added_during_the_run(self):
        outbox.enqueue(self.queue, dummy_events("first", 50), BINDING)
        site = SimulatedSite()

        async def send_while_locked(batch):
            # While a batch is in flight the queue is write-locked: one sender, no concurrent writers.
            if not site.requests:
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    outbox.enqueue(self.queue, dummy_events("blocked", 25), BINDING)
            return await site.send(batch)

        async def pause_and_append(seconds):
            # Another reviewed file arrives between batches, while the drain is still running.
            self.pauses.append(seconds)
            if len(self.pauses) == 1:
                outbox.enqueue(self.queue, dummy_events("late", 25), BINDING)

        result = await drain(self.queue, BINDING, send_while_locked, 1000, 120, pause_and_append)
        self.assertEqual(len(site.requests), 2)
        self.assertNotIn("blocked-0000", site.stored)
        self.assertEqual(result["ingested"], 50)
        self.assertEqual((result["batches"], result["pending"]), (1, 25))
        self.assertEqual(self.pauses, [0.5])
        # The late batch is delivered by the next run, after the original ones.
        result = await drain(self.queue, BINDING, site.send, 1000, 120, self.pause)
        self.assertEqual(site.requests[-1][0], "late-0000")
        self.assertEqual(result["pending"], 0)

    async def test_crash_after_remote_commit_replays_same_keys_as_duplicates(self):
        outbox.enqueue(self.queue, dummy_events("crash", 60), BINDING)
        site = SimulatedSite()

        async def stored_then_crashed(batch):
            await site.send(batch)
            raise SimulatedCrash  # The process stops before the local queue is updated.

        with self.assertRaises(SimulatedCrash):
            await drain(self.queue, BINDING, stored_then_crashed, 10, 120, self.pause)
        self.assertEqual(outbox.status(self.queue)["pending"], 60)

        result = await drain(self.queue, BINDING, site.send, 10, 120, self.pause)
        self.assertEqual(site.requests[1], site.requests[0])
        self.assertEqual((result["ingested"], result["duplicates"], result["pending"]), (35, 25, 0))
        self.assertEqual(len(site.stored), 60)

    async def test_invalid_limits_leave_queue_untouched(self):
        outbox.enqueue(self.queue, dummy_events("limits", 30), BINDING)
        before = self.queue.read_bytes()
        site = SimulatedSite()
        for batches, per_minute in [(0, 60), (1001, 60), (10, 0), (10, 121)]:
            with self.subTest(batches=batches, per_minute=per_minute), self.assertRaises(ValueError):
                await drain(self.queue, BINDING, site.send, batches, per_minute, self.pause)
        self.assertEqual(site.requests, [])
        self.assertEqual(self.queue.read_bytes(), before)

    async def test_failed_batch_keeps_order_and_counts_each_attempt(self):
        outbox.enqueue(self.queue, dummy_events("order", 75), BINDING)
        site = SimulatedSite()

        async def rejected(batch):
            site.requests.append([e["idempotency_key"] for e in batch])
            return {"ingested": 0}

        for attempt in (1, 2):
            with self.assertRaises(ValueError):
                await drain(self.queue, BINDING, rejected, 10, 120, self.pause)
            self.assertEqual(outbox.status(self.queue), {"batches": 3, "pending": 75, "failed_attempts": attempt})
        self.assertEqual(site.requests[0], site.requests[1])
        result = await drain(self.queue, BINDING, site.send, 10, 120, self.pause)
        self.assertEqual(site.requests[2], site.requests[0])
        self.assertEqual(result["pending"], 0)

    def test_queue_file_safety_checks(self):
        with self.assertRaises(ValueError):
            outbox.enqueue(self.directory / "queue.json", dummy_events("x", 1), BINDING)
        with self.assertRaises(ValueError):
            outbox.status(self.directory / "missing.sqlite")
        foreign = self.directory / "other.sqlite"
        with closing(sqlite3.connect(foreign)) as db, db:
            db.execute("CREATE TABLE notes (body TEXT)")
        before = foreign.read_bytes()
        with self.assertRaisesRegex(ValueError, "dedicated"):
            outbox.enqueue(foreign, dummy_events("x", 1), BINDING)
        self.assertEqual(foreign.read_bytes(), before)


class SnapshotRecoveryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.snapshot = self.directory / "snapshot.json"
        event = dict(id="evt-1", timestamp="2026-01-01T00:00:00Z", received_at="2026-01-01T00:00:01Z",
                     source="custom", host="lab-host-01", user="analyst", action="log", outcome="unknown",
                     src_ip="192.0.2.10", dst_ip="", process="", command="", message="dummy event",
                     raw="{}", sample=1, risk=10, severity="info", techniques="[]", evidence="[]",
                     idempotency="dummy-1")
        alert = dict(id="alt-1", event_id="evt-1", created_at="2026-01-01T00:00:02Z", title="Dummy alert",
                     severity="low", risk=40, status="open", evidence="[]", techniques="[]", summary="dummy")
        self.tables = {name: [] for name in TABLES}
        self.tables["events"].append(event)
        self.tables["alerts"].append(alert)

    def write(self):
        self.snapshot.write_text(json.dumps({"format": "opensoc-backup-v1",
            "created_at": "2026-01-01T00:00:03Z", "tables": self.tables}), encoding="utf-8")

    def leftovers(self):
        return sorted(p.name for p in self.directory.iterdir() if p.name != "snapshot.json")

    def test_two_restores_of_one_snapshot_are_identical(self):
        self.write()
        first, second = self.directory / "a.sqlite", self.directory / "b.sqlite"
        a, b = restore(self.snapshot, first), restore(self.snapshot, second)
        self.assertEqual(a["sha256"], b["sha256"])
        self.assertEqual(a["counts"], {**{t: 0 for t in TABLES}, "events": 1, "alerts": 1})
        with closing(sqlite3.connect(first)) as x, closing(sqlite3.connect(second)) as y:
            self.assertEqual(x.execute("SELECT * FROM events").fetchall(), y.execute("SELECT * FROM events").fetchall())
            self.assertEqual(x.execute("SELECT * FROM alerts").fetchall(), y.execute("SELECT * FROM alerts").fetchall())
            self.assertEqual(x.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        self.assertEqual(self.leftovers(), ["a.sqlite", "b.sqlite"])

    def test_rejected_snapshot_leaves_no_partial_output(self):
        self.tables["alerts"][0]["event_id"] = "missing-event"
        self.write()
        output = self.directory / "never.sqlite"
        with self.assertRaises(ValueError):
            restore(self.snapshot, output)
        self.assertEqual(self.leftovers(), [])

    def test_duplicate_record_ids_are_rejected(self):
        self.tables["events"].append(dict(self.tables["events"][0]))
        self.write()
        output = self.directory / "dupe.sqlite"
        with self.assertRaises((ValueError, sqlite3.IntegrityError)):
            restore(self.snapshot, output)
        self.assertEqual(self.leftovers(), [])

    def test_output_inside_the_checkout_is_refused(self):
        self.write()
        inside = ROOT / "ops" / "never-created-by-tests.sqlite"
        with self.assertRaisesRegex(ValueError, "outside the checkout"):
            restore(self.snapshot, inside)
        self.assertFalse(inside.exists())


if __name__ == "__main__":
    unittest.main()
