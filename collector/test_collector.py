import asyncio
import socket
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch
import httpx
from app import MAX_RETRY_AFTER, app, destination, forward, retry_after

class CollectorTests(unittest.TestCase):
    def test_destination_rejects_insecure_or_credential_urls(self):
        for value in ["http://example.com", "https://name:secret@example.com", "https://example.com/private", "https://example.com?q=secret"]:
            with self.subTest(value=value), patch.dict("os.environ", {"SOC_URL": value}):
                with self.assertRaises(ValueError): destination()

    def test_loopback_development_is_allowed(self):
        with patch.dict("os.environ", {"SOC_URL": "http://127.0.0.1:5173"}):
            self.assertEqual(destination(), "http://127.0.0.1:5173/api/ingest")

    def call_local_endpoint(self, headers=None, client=("127.0.0.1", 50000), events=({"message": "x"},)):
        """Call the loopback service in process through ASGI. Forwarding, sleeps and sockets are blocked."""
        async def run():
            transport = httpx.ASGITransport(app=app, client=client)
            async with httpx.AsyncClient(transport=transport, base_url="http://collector.test") as local:
                return await local.post("/events", json={"events": list(events)}, headers=headers or {})
        upstream = AsyncMock(side_effect=AssertionError("forward must not be called"))
        no_sleep = AsyncMock(side_effect=AssertionError("no sleep expected"))
        # Outbound connections need name resolution or create_connection; the event loop's own
        # internal socket pair on Windows uses neither, so both are blocked here.
        offline = AssertionError("no network expected")
        with patch("app.forward", new=upstream), patch("app._pause", new=no_sleep), \
                patch.object(socket, "getaddrinfo", side_effect=offline), \
                patch.object(socket, "create_connection", side_effect=offline):
            result = asyncio.run(run())
        upstream.assert_not_awaited()
        no_sleep.assert_not_awaited()
        return result

    def test_local_endpoint_requires_token(self):
        with patch.dict("os.environ", {"COLLECTOR_LOCAL_TOKEN": "local-test"}):
            self.assertEqual(self.call_local_endpoint().status_code, 401)
            self.assertEqual(self.call_local_endpoint({"Authorization": "Bearer wrong"}).status_code, 401)

    def test_local_endpoint_is_unavailable_without_configured_token(self):
        with patch.dict("os.environ", {"COLLECTOR_LOCAL_TOKEN": ""}):
            self.assertEqual(self.call_local_endpoint({"Authorization": "Bearer "}).status_code, 401)

    def test_local_endpoint_rejects_unknown_peer(self):
        with patch.dict("os.environ", {"COLLECTOR_LOCAL_TOKEN": "local-test"}):
            result = self.call_local_endpoint({"Authorization": "Bearer local-test"}, client=None, events=[{}])
            self.assertEqual(result.status_code, 403)

    def test_local_endpoint_rejects_non_loopback_client(self):
        with patch.dict("os.environ", {"COLLECTOR_LOCAL_TOKEN": "local-test"}):
            # Only real loopback addresses pass. The former test-only "testclient" name is refused.
            for host in ["192.0.2.50", "testclient", "localhost"]:
                with self.subTest(host=host):
                    result = self.call_local_endpoint({"Authorization": "Bearer local-test"}, client=(host, 50000))
                    self.assertEqual(result.status_code, 403)
            for host in ["127.0.0.1", "::1"]:
                with self.subTest(host=host):
                    # An empty event passes the loopback check, then fails validation before any forwarding.
                    result = self.call_local_endpoint({"Authorization": "Bearer local-test"}, client=(host, 50000),
                                                      events=[{}])
                    self.assertEqual(result.status_code, 400)

    def test_forward_sets_both_boundaries(self):
        def handler(request):
            self.assertEqual(request.headers["Authorization"], "Bearer osc_test")
            self.assertEqual(request.headers["OAI-Sites-Authorization"], "Bearer platform-test")
            return httpx.Response(201, json={"ingested": 1})
        with patch.dict("os.environ", {"SOC_URL": "https://soc.example.test", "SOC_INGEST_TOKEN": "osc_test", "SOC_SITE_BEARER": "platform-test"}):
            result = asyncio.run(forward([{"message": "x"}], httpx.MockTransport(handler)))
            self.assertEqual(result["ingested"], 1)

    def test_redirects_are_not_followed(self):
        with patch.dict("os.environ", {"SOC_URL": "https://soc.example.test", "SOC_INGEST_TOKEN": "osc_test"}):
            with self.assertRaises(ValueError):
                asyncio.run(forward([{"message": "x"}], httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location": "https://other.test"}))))

RETRY_ENV = {"SOC_URL": "https://soc.example.test", "SOC_INGEST_TOKEN": "osc_test"}
FIXED_NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)

class RetryAfterTests(unittest.TestCase):
    """Offline: MockTransport replaces the network and the pause is recorded, never slept."""

    def send(self, responses):
        calls, waits = [], []
        def handler(request):
            calls.append(request)
            return responses[min(len(calls), len(responses)) - 1]
        async def pause(seconds):
            waits.append(seconds)
        with patch.dict("os.environ", RETRY_ENV), patch("app._pause", new=pause), patch("app._now", new=lambda: FIXED_NOW):
            try:
                return asyncio.run(forward([{"message": "x"}], httpx.MockTransport(handler))), calls, waits
            except ValueError as error:
                return error, calls, waits

    ok = httpx.Response(201, json={"ingested": 1})

    def test_429_waits_for_server_delay_before_retrying(self):
        result, calls, waits = self.send([httpx.Response(429, headers={"Retry-After": "37"}), self.ok])
        self.assertEqual(result["ingested"], 1)
        self.assertEqual(len(calls), 2)
        self.assertEqual(waits, [37])

    def test_503_respects_server_delay(self):
        result, calls, waits = self.send([httpx.Response(503, headers={"Retry-After": "5"}), self.ok])
        self.assertEqual((result["ingested"], len(calls), waits), (1, 2, [5]))

    def test_short_server_delay_never_shortens_existing_backoff(self):
        result, _, waits = self.send([httpx.Response(429, headers={"Retry-After": "0"}),
                                      httpx.Response(429, headers={"Retry-After": "1"}), self.ok])
        self.assertEqual(result["ingested"], 1)
        self.assertEqual(waits, [1, 2])

    def test_http_date_delay_is_respected(self):
        later = (FIXED_NOW + timedelta(seconds=42)).strftime("%a, %d %b %Y %H:%M:%S GMT")
        result, _, waits = self.send([httpx.Response(429, headers={"Retry-After": later}), self.ok])
        self.assertEqual((result["ingested"], waits), (1, [42]))

    def test_maximum_delay_is_allowed(self):
        result, _, waits = self.send([httpx.Response(429, headers={"Retry-After": str(MAX_RETRY_AFTER)}), self.ok])
        self.assertEqual((result["ingested"], waits), (1, [MAX_RETRY_AFTER]))

    def test_excessive_delay_fails_without_early_retry(self):
        cases = [(429, v) for v in [str(MAX_RETRY_AFTER + 1), "86400", "9" * 40,
                                    (FIXED_NOW + timedelta(seconds=MAX_RETRY_AFTER + 1)).strftime("%a, %d %b %Y %H:%M:%S GMT"),
                                    (FIXED_NOW + timedelta(hours=2)).strftime("%a, %d %b %Y %H:%M:%S GMT")]]
        cases += [(503, "120"), (429, "0" * 12 + "120"), (429, "0" * 40 + "61"), (503, "0" * 100 + "9" * 30)]
        for status, value in cases:
            with self.subTest(status=status, value=value):
                # A successful response is available, so any early retry would show up as a second call.
                result, calls, waits = self.send([httpx.Response(status, headers={"Retry-After": value}), self.ok])
                self.assertIsInstance(result, ValueError)
                self.assertIn("not acknowledged", str(result))
                self.assertEqual((len(calls), waits), (1, []))

    def test_missing_or_malformed_header_uses_existing_backoff(self):
        for headers in [{}, {"Retry-After": ""}, {"Retry-After": "soon"}, {"Retry-After": "-5"}, {"Retry-After": "1.5"},
                        [(b"Retry-After", "１０".encode("utf-8"))],{"Retry-After": "Mon, 99 Foo 2026 25:61:00 GMT"},
                        {"Retry-After": "Sun, 20 Dec 2026 12:00:42"}, {"Retry-After": "x" * 500}]:
            with self.subTest(headers=headers):
                result, calls, waits = self.send([httpx.Response(429, headers=headers),
                                                  httpx.Response(429, headers=headers), self.ok])
                self.assertEqual((result["ingested"], len(calls), waits), (1, 3, [1, 2]))

    def test_other_gateway_errors_ignore_retry_after(self):
        result, _, waits = self.send([httpx.Response(502, headers={"Retry-After": "3600"}),
                                      httpx.Response(504, headers={"Retry-After": "3600"}), self.ok])
        self.assertEqual((result["ingested"], waits), (1, [1, 2]))

    def test_attempts_remain_bounded(self):
        result, calls, waits = self.send([httpx.Response(429, headers={"Retry-After": "10"})])
        self.assertIsInstance(result, ValueError)
        self.assertIn("HTTP 429", str(result))
        self.assertEqual((len(calls), waits), (3, [10, 10]))

    def test_retried_batch_still_requires_exact_acknowledgement(self):
        result, calls, _ = self.send([httpx.Response(429, headers={"Retry-After": "2"}),
                                      httpx.Response(201, json={"ingested": 5})])
        self.assertIsInstance(result, ValueError)
        self.assertEqual(len(calls), 2)

    def test_retry_does_not_follow_redirects(self):
        result, calls, _ = self.send([httpx.Response(429, headers={"Retry-After": "2"}),
                                      httpx.Response(302, headers={"Location": "https://other.test"})])
        self.assertIsInstance(result, ValueError)
        self.assertEqual([str(c.url) for c in calls], ["https://soc.example.test/api/ingest"] * 2)

    def test_retry_after_parser(self):
        self.assertIsNone(retry_after(None))
        self.assertEqual(retry_after(" 7 "), 7)
        # Regression: leading zeros must not truncate a long delay down to 0.
        self.assertEqual(retry_after("0" * 12 + "120"), 120)
        self.assertEqual(retry_after("0" * 50 + "37"), 37)
        self.assertEqual(retry_after("000"), 0)
        self.assertEqual(retry_after("9" * 40), float("inf"))
        with patch("app._now", new=lambda: FIXED_NOW):
            self.assertEqual(retry_after("Sun, 20 Dec 2026 11:00:00 GMT"), 0)

    def test_zero_padded_valid_delay_is_respected(self):
        result, calls, waits = self.send([httpx.Response(429, headers={"Retry-After": "0" * 20 + "45"}), self.ok])
        self.assertEqual((result["ingested"], len(calls), waits), (1, 2, [45]))

if __name__ == "__main__": unittest.main()
