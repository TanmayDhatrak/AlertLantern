import test from "node:test";
import assert from "node:assert/strict";
import { GET, POST } from "../app/api/[...path]/route";
import type { ApiBody, Row } from "./api-types";
import { env, settled } from "./worker-env";
import { run } from "../lib/server/core";
import { runDueFeeds } from "../lib/server/feeds";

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
        assert.equal(init?.redirect, "manual");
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

// Scheduled downloads. The feed is always a stub, and time passes by moving the stored due time.
const FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";
const HOURS = 3_600_000;
async function withFeed(respond: () => Promise<Response> | Response, work: (calls: () => number) => Promise<void>) {
  const original = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    calls++;
    assert.equal(String(url), FEED_URL);
    assert.deepEqual(Object.keys(init || {}).sort(), ["redirect", "signal"], "no body, headers or credentials are sent");
    assert.equal(init?.redirect, "manual");
    return respond();
  }) as typeof fetch;
  try { await work(() => calls); } finally { globalThis.fetch = original; }
}
const makeDue = (owner: string) => run("UPDATE feed_schedules SET next_at=? WHERE owner=?", "2000-01-01T00:00:00.000Z", owner);
const active = (rows: Row[]) => rows.filter(r => r.status === "active").map(r => r.value).sort();
const feedOf = async (a: ReturnType<typeof client>) => {
  const { indicators, feed } = (await a("intelligence")).body;
  return { active: active(indicators), all: indicators as Row[], feed: feed as Row, waits: Math.round((Date.parse(feed.next_at) - Date.now()) / HOURS) };
};
const ips = (from: number, count: number) => Array.from({ length: count }, (_, i) => "192.0.2." + (from + i)).sort();

test("daily downloads stay off until the owner turns them on, then update only that source", async () => {
  const a = client("schedule-basic");
  await withFeed(() => new Response(list("# synthetic", ...ips(1, 4))), async calls => {
    await runDueFeeds();
    assert.deepEqual((await feedOf(a)).feed, { source: "Feodo Tracker", url: FEED_URL, enabled: false, next_at: null,
      attempted_at: null, succeeded_at: null, failures: 0, error: null });
    await a("intelligence", { type: "ip", value: "192.0.2.4", note: "manual" });
    await settled();
    assert.equal(calls(), 0, "nothing is requested while the schedule is off");
    for (const enabled of [undefined, "true", 1]) assert.equal((await a("intelligence/schedule", { enabled })).status, 400);
    const on = await a("intelligence/schedule", { enabled: true });
    assert.equal(on.status, 200);
    assert.deepEqual([on.body.feed.enabled, on.body.feed.error, calls()], [true, null, 1], "the first download runs at once");
    const first = await feedOf(a);
    assert.deepEqual([first.active, first.waits], [ips(1, 4), 24]);
    assert.deepEqual(byValue(first.all)["192.0.2.4"].note, "manual", "a manual entry is never taken over");
    assert.match(byValue(first.all)["192.0.2.1"].note, /^Feodo Tracker IP list · downloaded \d{4}-\d\d-\d\d$/);
    assert.equal(byValue(first.all)["192.0.2.1"].expires_at, null, "entries last until a later list drops them");
    await a("ingest", { events: [{ source: "network", action: "network", message: "synthetic", host: "h", idempotency_key: "early" }] });
    await settled();
    assert.equal(calls(), 1, "not due yet");
  });
  const audit = JSON.stringify((await a("audit")).body.audit);
  assert.match(audit, /4 downloaded entries from Feodo Tracker, 0 retired/);
  assert.match(audit, /"actor":"schedule-[a-f0-9]{16}"/, "automatic changes are told apart from the owner's");
});

test("a due download runs in the background of the next change and can be turned off", async () => {
  const a = client("schedule-due");
  await withFeed(() => new Response(list(...ips(1, 4))), async () => { await a("intelligence/schedule", { enabled: true }); });
  await makeDue("schedule-due");
  await withFeed(() => new Response(list(...ips(2, 4))), async calls => {
    await a("intelligence");
    await settled();
    assert.equal(calls(), 0, "reading the page never starts a download");
    assert.equal((await a("ingest", { events: [{ source: "network", action: "network", message: "synthetic", host: "h", idempotency_key: "due" }] })).status, 201);
    await settled();
    assert.equal(calls(), 1);
    const now = await feedOf(a);
    assert.deepEqual([now.active, now.all.length], [ips(2, 4), 5], "the missing entry is retired, not deleted");
    await makeDue("schedule-due");
    const off = await a("intelligence/schedule", { enabled: false });
    assert.deepEqual([off.body.feed.enabled, off.body.feed.next_at], [false, null]);
    await runDueFeeds();
    await settled();
    assert.equal(calls(), 1);
    assert.deepEqual((await feedOf(a)).active, ips(2, 4), "turning it off keeps the entries");
  });
});

test("a failed, malformed, empty or suddenly shorter download keeps the last good list", async () => {
  const a = client("schedule-failure");
  await withFeed(() => new Response(list(...ips(1, 10))), async () => { await a("intelligence/schedule", { enabled: true }); });
  const good = JSON.stringify((await a("intelligence")).body.indicators);
  const unavailable = "The download was empty, invalid or unavailable.";
  const cases: [string, () => Promise<Response> | Response, string | RegExp, number][] = [
    ["offline", () => Promise.reject(new Error("PROVIDER_DOWN")), unavailable, 1],
    ["server error", () => new Response("PROVIDER_ERROR_BODY", { status: 503 }), unavailable, 2],
    ["empty", () => new Response("# empty\n"), unavailable, 4],
    ["bad line", () => new Response(list(...ips(1, 10), "999.0.0.1")), unavailable, 8],
    ["wrong type", () => new Response(list(...ips(1, 10), "bad.example")), unavailable, 16],
    ["web page", () => new Response("<html>PROVIDER_LOGIN</html>"), unavailable, 24],
    ["too large", () => new Response("#".repeat(500_001)), unavailable, 24],
    ["truncated", () => new Response(list(...ips(1, 4))), /retire 6 of 10 active entries.*Nothing was changed\. To accept the shorter list, preview it under Import list\./, 24],
  ];
  for (const [i, [name, respond, message, hours]] of cases.entries()) {
    await makeDue("schedule-failure");
    await withFeed(respond, async calls => { await runDueFeeds(); assert.equal(calls(), 1, name); });
    const body = (await a("intelligence")).body;
    assert.equal(JSON.stringify(body.indicators), good, name + " changed the list");
    if (typeof message === "string") assert.equal(body.feed.error, message, name); else assert.match(body.feed.error, message, name);
    assert.deepEqual([body.feed.failures, Math.round((Date.parse(body.feed.next_at) - Date.now()) / HOURS)], [i + 1, hours], name + " retry");
    assert.ok(body.feed.succeeded_at, "the last good time is kept");
  }
  assert.doesNotMatch(JSON.stringify([(await a("audit")).body, (await a("intelligence")).body]), /PROVIDER_/);
  await makeDue("schedule-failure");
  await withFeed(() => new Response(list(...ips(1, 9))), async () => { await runDueFeeds(); });
  const healed = await feedOf(a);
  assert.deepEqual([healed.active, healed.feed.failures, healed.feed.error, healed.waits], [ips(1, 9), 0, null, 24]);
});

test("overlapping runs download once, workspaces share one download and a late result is dropped", async () => {
  const [a, b] = [client("schedule-one"), client("schedule-two")];
  await withFeed(() => new Response(list(...ips(1, 4))), async () => {
    for (const c of [a, b]) await c("intelligence/schedule", { enabled: true });
  });
  for (const owner of ["schedule-one", "schedule-two"]) await makeDue(owner);
  await withFeed(() => new Response(list(...ips(1, 5))), async calls => {
    await Promise.all([runDueFeeds("schedule-one"), runDueFeeds("schedule-one"), runDueFeeds("schedule-one")]);
    assert.equal(calls(), 1);
    assert.deepEqual((await feedOf(b)).active, ips(1, 4), "another workspace is untouched");
    for (const owner of ["schedule-one", "schedule-two"]) await makeDue(owner);
    await runDueFeeds();
    assert.equal(calls(), 2, "both due workspaces used one download");
    assert.deepEqual((await feedOf(b)).active, ips(1, 5));
  });
  // Turned off, or claimed again after the lease ran out, while a slow download is still running.
  let release: (r: Response) => void = () => {};
  const slow = () => new Promise<Response>(resolve => { release = resolve; });
  await makeDue("schedule-one");
  await withFeed(slow, async () => {
    const running = runDueFeeds("schedule-one");
    while (!(await feedOf(a)).feed.attempted_at || (await feedOf(a)).waits > 1) await new Promise(r => setTimeout(r, 1));
    await new Promise(r => setTimeout(r, 5));
    assert.ok((await feedOf(a)).feed.next_at > new Date().toISOString(), "a claimed run can start again only after its lease");
    await a("intelligence/schedule", { enabled: false });
    release(new Response(list("198.51.100.1", ...ips(1, 5))));
    await running;
  });
  const stopped = await feedOf(a);
  assert.deepEqual([stopped.active, stopped.feed.enabled, stopped.feed.error], [ips(1, 5), false, null], "a late result is dropped");
});

test("only the owner can change the schedule, and downloads stop before the backup limit", async () => {
  const a = client("schedule-owner");
  const previous = env.SOC_TEAM_JSON;
  env.SOC_TEAM_JSON = JSON.stringify({ owner: "schedule-owner", analysts: ["schedule-analyst"], viewers: ["schedule-viewer"] });
  try {
    for (const actor of ["schedule-analyst", "schedule-viewer"]) {
      assert.equal((await client(actor)("intelligence/schedule", { enabled: true })).status, 403);
      assert.equal((await client(actor)("intelligence")).body.feed.enabled, false, "everyone can see the state");
    }
  } finally { if (previous === undefined) delete env.SOC_TEAM_JSON; else env.SOC_TEAM_JSON = previous; }
  await run("INSERT INTO indicators(id,owner,value,type,note,created_at) WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<4499) SELECT 'full-'||i,?,'h'||i||'.example','domain','','2026-01-01T00:00:00.000Z' FROM n", "schedule-owner");
  await withFeed(() => new Response(list(...ips(1, 4))), async () => {
    const on = await a("intelligence/schedule", { enabled: true });
    assert.match(on.body.feed.error, /close to its storage limit/);
    assert.equal((await a("intelligence")).body.indicators.length, 4499);
  });
});
