"""Offline tests. No real event channel or network client is used."""
import asyncio
import io
import os
import socket
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

import app
import outbox
import review


def data(rows):
    return b"\n".join(review.encode(row) for row in rows)


class IntakeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.source = Path(temporary.name, "example.jsonl")
        self.queue = Path(temporary.name, "test.sqlite")
        self.source.write_bytes(data([{"message": "event %d" % i} for i in range(27)]))
        config = patch.dict(os.environ, {
            "SOC_URL": "https://soc.example.test",
            "SOC_INGEST_TOKEN": "osc_example",
            "COLLECTOR_LOCAL_TOKEN": "local-example",
        }, clear=True)
        config.start()
        self.addCleanup(config.stop)

    def cli(self, *argv):
        return asyncio.run(app.cli([str(arg) for arg in argv]))

    def test_reject_ambiguous_destinations(self):
        for value in ["https://@example.com", "https://localhost:65536", "https://example.com/;extra",
                      "https://example.com?", "https://example.com#x", "http://127.0.0.1:0"]:
            with self.subTest(value=value), patch.dict(os.environ, {"SOC_URL": value}):
                with self.assertRaises(ValueError):
                    app.destination()

    def test_check_offline_and_order_by_instant(self):
        self.source.write_bytes(b"\xef\xbb\xbf" + data([
            {"TimeCreated": "2026-01-01T05:00:00Z", "EventID": 4624, "Computer": "example-a"},
            {"TimeCreated": "2026-01-01T05:20:00+01:00", "EventID": 4625, "Computer": "example-a"},
        ]))
        with patch.dict(os.environ, clear=True), patch("app.forward") as transport:
            result = self.cli(self.source, "--check")
            transport.assert_not_called()
        self.assertEqual(result["checked"], 2)
        self.assertEqual(result["with_host"], 2)
        self.assertEqual(result["sent"], 0)
        self.assertNotIn("example-a", str(result))
        events = review.review(self.source)
        self.assertEqual([event["EventID"] for event in events], [4625, 4624])
        self.assertEqual(events, review.review_stream(io.BytesIO(self.source.read_bytes())))
        self.assertFalse(self.queue.exists())

    def test_bad_final_line_never_partially_uploads_or_enqueues(self):
        with self.source.open("ab") as stream:
            stream.write(b'\n{"message":"private-text","message":"two"}')
        with patch("app.forward") as transport:
            for opts in [[], ["--queue", self.queue]]:
                with self.assertRaisesRegex(ValueError, "line 28") as error:
                    self.cli(self.source, *opts)
                self.assertNotIn("private-text", str(error.exception))
            transport.assert_not_called()
        self.assertFalse(self.queue.exists())

    def test_malformed_input_and_duplicate_keys_rejected(self):
        event = {"message": "ok", "idempotency_key": "stable"}
        for invalid in [
            b'{"EventID":4625,"timestamp":"2026-01-01T12:00:00"}',
            b'{"message":"test","extra":NaN}', b'[]', b'', b'{}', b'{"message":"\xff"}',
            data([event, event]), data([{**event, "idempotency_key": " stable "}]),
            data([{**event, "message": "x" * review.MAX_EVENT}]),
        ]:
            with self.assertRaises(ValueError):
                review.review_stream(io.BytesIO(invalid))

    def test_unicode_batch_limits(self):
        events = [{"message": "€" * 21000} for _ in range(17)]
        grouped = list(review.batches(events))
        self.assertEqual([len(g) for g in grouped], [15, 2])
        for group in grouped:
            self.assertLessEqual(len(review.encode({"events": group})), review.MAX_BATCH)

    def test_http_preparation_before_forwarding(self):
        header = {"Authorization": "Bearer local-example"}

        async def requests():
            # In-process ASGI call from a loopback client address; no server or socket is opened.
            transport = httpx.ASGITransport(app=app.app, client=("127.0.0.1", 50000))
            async with httpx.AsyncClient(transport=transport, base_url="http://collector.test") as client:
                accepted = await client.post("/events", headers=header,
                                             json={"events": [{"message": "Bearer private", "token": "sensitive"}]})
                rejected = await client.post("/events", json={"events": [{}]}, headers=header)
            return accepted, rejected

        offline = AssertionError("no network expected")
        no_sleep = AsyncMock(side_effect=AssertionError("no sleep expected"))
        with patch("app.forward", new=AsyncMock(return_value={"ingested": 1})) as send, \
                patch("app._pause", new=no_sleep), \
                patch.object(socket, "getaddrinfo", side_effect=offline), \
                patch.object(socket, "create_connection", side_effect=offline):
            accepted, rejected = asyncio.run(requests())
        self.assertEqual(accepted.status_code, 200)
        args = send.await_args.args[0][0]
        self.assertEqual(args["token"], "[REDACTED]")
        self.assertNotIn("private", args["message"])
        self.assertTrue(args["idempotency_key"])
        self.assertEqual(rejected.status_code, 400)
        send.assert_awaited_once()
        no_sleep.assert_not_awaited()

    def test_no_credentials_or_recognized_secrets_in_payload(self):
        self.source.write_bytes(data([{"message": "passwd=private-data", "details": {"apiKey": "private-key"}}]))
        with patch("app.forward") as send:
            self.assertEqual(self.cli(self.source, "--queue", self.queue)["queued"], 1)
            send.assert_not_called()
        with closing(sqlite3.connect(self.queue)) as db:
            payload = db.execute("SELECT payload FROM outbox").fetchone()[0]
        self.assertNotIn(b"private", payload)
        self.assertNotIn(b"osc_example", self.queue.read_bytes())
        self.assertIn(b"[REDACTED]", payload)

    def test_fifo_resume_after_bad_ack(self):
        queue = ["--queue", self.queue]
        self.assertEqual(self.cli(self.source, *queue)["queued"], 27)
        self.assertEqual(self.cli(self.source, *queue)["queued"], 0)
        first = AsyncMock(side_effect=[{"ingested": 25}, {"ingested": 1}])
        with patch("app.forward", new=first), self.assertRaises(ValueError):
            self.cli(*queue, "--flush")
        with patch.dict(os.environ, clear=True):
            self.assertEqual(self.cli(*queue, "--status"), {"failed_attempts": 1, "pending": 2, "batches": 1})
        retry = AsyncMock(return_value={"ingested": 1, "duplicates": 1})
        with patch("app.forward", new=retry):
            result = self.cli(*queue, "--flush")
        self.assertEqual(result["pending"], 0)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(first.await_args_list[-1], retry.await_args_list[0])

    def test_refuse_retargeting_and_corrupt_data(self):
        self.cli(self.source, "--queue", self.queue)
        with patch("app.forward") as send:
            for config in [{"SOC_INGEST_TOKEN": "osc_other"}, {"SOC_URL": "https://other.example.test"}]:
                with patch.dict(os.environ, config), self.assertRaisesRegex(ValueError, "different destination"):
                    self.cli("--queue", self.queue, "--flush")
            with closing(sqlite3.connect(self.queue)) as db, db:
                db.execute("UPDATE outbox SET payload=?", (b"[]",))
            with self.assertRaisesRegex(ValueError, "Damaged queue"):
                self.cli("--queue", self.queue, "--flush")
            send.assert_not_called()
        self.assertEqual(outbox.status(self.queue)["pending"], 27)

    def test_overflow_rolls_back_entire_file(self):
        with patch("outbox.MAX_PENDING_BYTES", 128), self.assertRaises(ValueError):
            self.cli(self.source, "--queue", self.queue)
        self.assertEqual(outbox.status(self.queue)["pending"], 0)

    def test_ambiguous_200_response_is_not_success(self):
        for value in [b'{}', b'{"ingested":true}', b'{"ingested":2,"duplicates":-1}', b'<html>sign in</html>']:
            with self.assertRaises(ValueError):
                asyncio.run(app.forward([{"message": "test"}], httpx.MockTransport(
                    lambda request: httpx.Response(200, content=value))))
