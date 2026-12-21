import json
import tempfile
from pathlib import Path
import unittest
from drain import drain, outbox


class QueueTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name, "test.sqlite")
        outbox.enqueue(self.path, [{"message": f"lab {i}"} for i in range(52)], "unit")
        self.pauses = []
        self.sent = []

    async def send(self, batch):
        self.sent.extend(event["message"] for event in batch)
        return {"ingested":len(batch)}

    async def pause(self, seconds):
        self.pauses.append(seconds)

    async def test_order_limit_and_rate(self):
        result = await drain(self.path, "unit", self.send, 2, 120, self.pause)
        self.assertEqual(result["pending"], 2)
        self.assertEqual(result["ingested"], 50)
        self.assertEqual(self.sent, [f"lab {i}" for i in range(50)])
        self.assertEqual(self.pauses, [0.5])

    def test_cli_prints_safe_retry_advice_without_remote_text(self):
        import contextlib
        import io
        from unittest.mock import AsyncMock, patch
        import app
        from drain import main
        stderr = io.StringIO()
        with (patch("sys.argv", ["drain", str(self.path), "--send-reviewed"]),
              patch.object(app, "destination", return_value="https://soc.example.test"),
              patch.object(app, "upstream_headers", return_value={"Authorization":"dummy"}),
              patch.object(outbox, "binding", return_value="unit"),
              patch.object(app, "forward", AsyncMock(side_effect=outbox.RetryLater("private test message"))),
              contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as stop):
            main()
        self.assertEqual(stop.exception.code, 1)
        self.assertIn("batch remains queued", stderr.getvalue())
        self.assertNotIn("private test message", stderr.getvalue())
        self.assertEqual(outbox.status(self.path)["pending"], 52)

    async def test_bad_ack_or_binding_keeps_queue(self):
        async def bad(batch):
            return {"ingested":0}
        with self.assertRaises(ValueError):
            await drain(self.path, "other", self.send, 5, 60)
        with self.assertRaises(ValueError):
            await drain(self.path, "unit", bad, 5, 60)
        self.assertFalse(self.sent)
        self.assertEqual(outbox.status(self.path)["pending"],52)

    async def test_excessive_retry_after_stops_drain_and_keeps_batch_queued(self):
        # End to end through the real forward(): synthetic events, simulated transport, recorded (never real) sleeps.
        import httpx
        from unittest.mock import patch
        import app
        env = {"SOC_URL": "https://soc.example.test", "SOC_INGEST_TOKEN": "osc_synthetic_test"}
        requests, waits = [], []
        def transport(request):
            requests.append(request)
            if len(requests) == 1:
                return httpx.Response(429, headers={"Retry-After": "120"})
            return httpx.Response(201, json={"ingested": len(json.loads(request.content)["events"])})
        async def record(seconds):
            waits.append(seconds)
        async def send(batch):
            return await app.forward(batch, httpx.MockTransport(transport))
        with patch.dict("os.environ", env, clear=False), patch.object(app, "_pause", new=record):
            bound = outbox.binding(app.destination(), app.upstream_headers()["Authorization"])
            queue = self.path.with_name("forward.sqlite")
            outbox.enqueue(queue, [{"message": f"synthetic {i}"} for i in range(52)], bound)
            before = outbox.status(queue)
            with self.assertRaisesRegex(outbox.RetryLater, "more than 60 seconds"):
                await drain(queue, bound, send, 5, 120, record)
            # One request, no retry, no inter-batch pause, nothing removed; the failure is counted.
            self.assertEqual(len(requests), 1)
            self.assertEqual(waits, [])
            self.assertEqual(outbox.status(queue), {**before, "failed_attempts": 1})
            first = [e["message"] for e in json.loads(requests[0].content)["events"]]
            # A later run resumes with the same front batch, in order.
            result = await drain(queue, bound, send, 5, 120, record)
            resent = [e["message"] for e in json.loads(requests[1].content)["events"]]
        self.assertEqual(resent, first)
        self.assertEqual(first[0], "synthetic 0")
        self.assertEqual(result["pending"], 0)
        self.assertEqual(result["ingested"], 52)


if __name__ == "__main__":
    unittest.main()
