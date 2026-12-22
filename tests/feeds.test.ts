import test from "node:test";
import assert from "node:assert/strict";
import { GET, POST } from "../app/api/[...path]/route";
import type { ApiBody, Row } from "./api-types";
import { run } from "../lib/server/core";

// All feed text is synthetic and uses documentation address ranges (RFC 5737) and example domains.
function client(owner: string) {
  return async (url: string, data?: object) => {
    const r = await (data ? POST : GET)(new Request("https://example.test/api/" + url, { method: data ? "POST" : "GET",
      headers: { "oai-authenticated-user-id": owner, "content-type": "application/json" }, body: data ? JSON.stringify(data) : undefined }));
    return { status: r.status, body: (r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text()) as ApiBody };
  };
}
const list = (...values: string[]) => values.join("\n");
const byValue = (rows: Row[]) => Object.fromEntries(rows.map(r => [r.value, r]));

test("imports record source attribution and an optional bounded expiry", async () => {
  const a = client("feed-attribution");
  const imported = await a("intelligence/import", { text: list("192.0.2.1", "bad.example"), note: "Synthetic list",
    source: "Synthetic Feed A", expires_days: 30 });
  assert.equal(imported.status, 201);
  assert.deepEqual(imported.body, { ok: true, added: 2, duplicates: 0 });
  const manual = await a("intelligence", { type: "ip", value: "192.0.2.9", note: "manual" });
  assert.equal(manual.status, 201);
  const rows = byValue((await a("intelligence")).body.indicators);
  assert.equal(rows["192.0.2.1"].source, "Synthetic Feed A");
  const days = (Date.parse(rows["192.0.2.1"].expires_at) - Date.parse(rows["192.0.2.1"].created_at)) / 86_400_000;
  assert.equal(days, 30);
  assert.equal(rows["192.0.2.9"].source, null);
  assert.equal(rows["192.0.2.9"].expires_at, null);
  for (const bad of [0, 366, 1.5, "ten"])
    assert.equal((await a("intelligence/import", { text: "192.0.2.50", expires_days: bad })).status, 400);
  assert.equal((await a("intelligence/import", { text: "192.0.2.50", source: "bad\u0007name" })).status, 400);
  assert.equal((await a("intelligence")).body.indicators.length, 3, "rejected imports wrote nothing");
});

test("refresh updates only its own source, retires missing entries and keeps other sources", async () => {
  const a = client("feed-refresh");
  await a("intelligence/import", { text: list("192.0.2.1", "192.0.2.2", "192.0.2.3"), source: "Feed A", note: "v1" });
  await a("intelligence/import", { text: list("198.51.100.7"), source: "Feed B", note: "other" });
  await a("intelligence", { type: "ip", value: "203.0.113.5", note: "manual" });
  assert.equal((await a("intelligence/import", { text: "192.0.2.1", refresh: true })).status, 400, "refresh needs a source");
  const refreshed = await a("intelligence/import", { refresh: true, source: "Feed A", note: "v2", expires_days: 7,
    text: list("192.0.2.1", "192.0.2.2", "192.0.2.4", "198.51.100.7", "203.0.113.5") });
  assert.equal(refreshed.status, 201);
  assert.deepEqual(refreshed.body, { ok: true, refreshed: 3, retired: 1, other_source: 2 });
  const rows = byValue((await a("intelligence")).body.indicators);
  assert.equal(rows["192.0.2.1"].note, "v2");
  assert.ok(rows["192.0.2.1"].expires_at > new Date().toISOString());
  assert.equal(rows["192.0.2.4"].source, "Feed A");
  assert.ok(rows["192.0.2.3"], "retired entries are kept, not deleted");
  assert.ok(rows["192.0.2.3"].expires_at <= new Date().toISOString());
  assert.deepEqual([rows["198.51.100.7"].source, rows["198.51.100.7"].note], ["Feed B", "other"]);
  assert.deepEqual([rows["203.0.113.5"].source, rows["203.0.113.5"].note], [null, "manual"]);
  const audit = (await a("audit")).body;
  assert.match(JSON.stringify(audit), /5 reviewed entries from Feed A, 1 retired/);
});

test("a truncated or failed refresh cannot replace good data", async () => {
  const a = client("feed-recovery");
  const full = Array.from({ length: 10 }, (_, i) => "192.0.2." + (i + 1));
  await a("intelligence/import", { text: list(...full), source: "Feed A" });
  const snapshot = JSON.stringify((await a("intelligence")).body.indicators);
  const truncated = await a("intelligence/import", { refresh: true, source: "Feed A", text: list(...full.slice(0, 3)) });
  assert.equal(truncated.status, 409);
  assert.match(truncated.body.error, /retire 7 of 10 active entries.*Nothing was changed/);
  const malformed = await a("intelligence/import", { refresh: true, source: "Feed A", text: list(...full, "999.0.0.1") });
  assert.equal(malformed.status, 400);
  assert.equal(JSON.stringify((await a("intelligence")).body.indicators), snapshot, "both failures left every row unchanged");
  const half = await a("intelligence/import", { refresh: true, source: "Feed A", text: list(...full.slice(0, 5)) });
  assert.equal(half.body.retired, 5, "retiring exactly half is allowed");
  const confirmed = await a("intelligence/import", { refresh: true, source: "Feed A", allow_shrink: true, text: "192.0.2.1" });
  assert.deepEqual(confirmed.body, { ok: true, refreshed: 1, retired: 4, other_source: 0 });
});

test("a failed or invalid preview fetch changes nothing and leaks no provider text", async () => {
  const a = client("feed-preview");
  await a("intelligence/import", { text: "192.0.2.1", source: "Feodo Tracker" });
  const before = JSON.stringify((await a("intelligence")).body.indicators);
  const original = globalThis.fetch;
  const responses = [
    () => Promise.reject(new Error("PROVIDER_DOWN")),
    () => Promise.resolve(new Response("PROVIDER_ERROR_BODY", { status: 503 })),
    () => Promise.resolve(new Response("# empty\n")),
    () => Promise.resolve(new Response("192.0.2.5\nbad.example\n")),
  ];
  try {
    for (const respond of responses) {
      let calls = 0;
      globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
        calls++;
        assert.equal(String(url), "https://feodotracker.abuse.ch/downloads/ipblocklist.txt");
        assert.equal(init?.redirect, "error");
        assert.equal(init?.body, undefined, "no workspace data is sent");
        return respond();
      }) as typeof fetch;
      const preview = await a("intelligence/preview");
      assert.equal(calls, 1);
      assert.equal(preview.status, 502);
      assert.doesNotMatch(JSON.stringify(preview.body), /PROVIDER_/);
    }
    globalThis.fetch = (async () => new Response("# synthetic\n192.0.2.77\n192.0.2.78\n")) as typeof fetch;
    const ok = await a("intelligence/preview");
    assert.deepEqual([ok.status, ok.body.text, ok.body.source], [200, "192.0.2.77\n192.0.2.78", "Feodo Tracker"]);
  } finally {
    globalThis.fetch = original;
  }
  assert.equal(JSON.stringify((await a("intelligence")).body.indicators), before, "previews never write");
});

test("expired and retired indicators stop matching new intake, and matches name their source", async () => {
  const a = client("feed-matching");
  await a("intelligence/import", { text: list("192.0.2.200", "192.0.2.201"), source: "Synthetic Feed A", note: "test list", expires_days: 1 });
  const event = (ip: string, key: string) => ({ timestamp: "2026-11-02T10:00:00.000Z", source: "network", action: "network",
    host: "lab-host-01", user: "", dst_ip: ip, message: "synthetic connection " + key, idempotency_key: key });
  await a("ingest", { events: [event("192.0.2.200", "feed-match-1")] });
  const first = (await a("events?scope=live&q=feed-match-1")).body.events[0];
  const hit = (typeof first.evidence === "string" ? JSON.parse(first.evidence) : first.evidence).find((e: Row) => e.engine === "intelligence");
  assert.equal(hit.detail, "ip: 192.0.2.200. Source: Synthetic Feed A. test list");
  // Simulate the passage of time by moving the stored expiry into the past.
  await run("UPDATE indicators SET expires_at=? WHERE owner=? AND value=?", "2000-01-01T00:00:00.000Z", "feed-matching", "192.0.2.200");
  await a("ingest", { events: [event("192.0.2.200", "feed-match-2"), event("192.0.2.201", "feed-match-3")] });
  const evidence = async (key: string) => {
    const e = (await a("events?scope=live&q=" + key)).body.events[0];
    return (typeof e.evidence === "string" ? JSON.parse(e.evidence) : e.evidence).map((x: Row) => x.engine);
  };
  assert.ok(!(await evidence("feed-match-2")).includes("intelligence"), "expired indicator no longer matches");
  assert.ok((await evidence("feed-match-3")).includes("intelligence"), "unexpired indicator still matches");
  assert.ok((await evidence("feed-match-1")).includes("intelligence"), "earlier findings are not rewritten");
});

test("the watchlist labels each indicator active, expired or retired, matching what intake uses", async () => {
  const { indicatorStatus } = await import("../lib/indicator-status");
  const now = "2026-11-02T10:00:00.000Z";
  assert.equal(indicatorStatus({ expires_at: null }, now), "active");
  assert.equal(indicatorStatus({ expires_at: "2026-11-03T10:00:00.000Z", updated_at: "2026-11-02T09:00:00.000Z" }, now), "active");
  assert.equal(indicatorStatus({ expires_at: now, updated_at: "2026-11-01T10:00:00.000Z" }, now), "expired", "expiry at the current instant has passed");
  assert.equal(indicatorStatus({ expires_at: "2026-11-01T10:00:00.000Z", updated_at: "2026-11-01T10:00:00.000Z" }, now), "retired");
  assert.equal(indicatorStatus({ expires_at: 5 as never }, now), "active", "a malformed value is not treated as retired");

  const a = client("feed-status");
  await a("intelligence/import", { text: list("192.0.2.60", "192.0.2.61", "192.0.2.62"), source: "Synthetic Feed S", note: "status list" });
  await a("intelligence/import", { text: "192.0.2.63", source: "Synthetic Feed T", expires_days: 1 });
  await a("intelligence", { type: "ip", value: "192.0.2.64", note: "manual" });
  // The refresh drops one entry, which is retired rather than deleted.
  const refreshed = await a("intelligence/import", { text: list("192.0.2.60", "192.0.2.61"), source: "Synthetic Feed S", refresh: true });
  assert.equal(refreshed.body.retired, 1);
  await run("UPDATE indicators SET expires_at=? WHERE owner=? AND value=?", "2000-01-01T00:00:00.000Z", "feed-status", "192.0.2.63");
  const rows = byValue((await a("intelligence")).body.indicators);
  assert.deepEqual(Object.fromEntries(Object.entries(rows as Record<string, { status: string }>).map(([v, r]) => [v, r.status])), {
    "192.0.2.60": "active", "192.0.2.61": "active", "192.0.2.62": "retired", "192.0.2.63": "expired", "192.0.2.64": "active" });
  assert.equal(rows["192.0.2.62"].source, "Synthetic Feed S", "retired entries keep their source for audit");
  // The label agrees with matching: only active entries produce intelligence evidence.
  const event = (ip: string, key: string) => ({ timestamp: "2026-11-02T10:00:00.000Z", source: "network", action: "network",
    host: "lab-host-01", user: "", dst_ip: ip, message: "synthetic connection " + key, idempotency_key: key });
  await a("ingest", { events: Object.keys(rows).map((ip, i) => event(ip, "feed-status-" + i)) });
  for (const [i, ip] of Object.keys(rows).entries()) {
    const e = (await a("events?scope=live&q=feed-status-" + i)).body.events[0];
    const engines = (typeof e.evidence === "string" ? JSON.parse(e.evidence) : e.evidence).map((x: { engine: string }) => x.engine);
    assert.equal(engines.includes("intelligence"), rows[ip].status === "active", ip + " is " + rows[ip].status);
  }
  // Re-adding a retired value through a later refresh makes it active again.
  await a("intelligence/import", { text: list("192.0.2.60", "192.0.2.61", "192.0.2.62"), source: "Synthetic Feed S", refresh: true });
  assert.equal(byValue((await a("intelligence")).body.indicators)["192.0.2.62"].status, "active");
});
