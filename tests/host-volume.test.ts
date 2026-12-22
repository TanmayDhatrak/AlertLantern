import test from "node:test";
import assert from "node:assert/strict";
import { normalize } from "../lib/engine";
import { evaluate } from "../lib/evaluation";
import { HostVolume, hostKey } from "../lib/host-volume";
import { DELETE, GET, POST } from "../app/api/[...path]/route";
import { rows } from "../lib/server/core";
import type { Row } from "./api-types";

// Synthetic hosts only. Five days of history with three events in each of two hours a day: 30 events, busiest
// hour 3. The limit is max(3 * 3, 3 + 10) = 13, so the 14th event in one UTC hour is the first above it.
const TITLE = "Unusual event volume on this host";
const at = (day: number, hour: number, minute = 0) => new Date(Date.UTC(2026, 4, 4 + day, hour, minute)).toISOString();
const event = (timestamp: string, host = "lab-host-01", n = 0) => normalize({ timestamp, host, source: "windows",
  action: "network", user: "service-" + (n % 7), message: "synthetic host volume" });
const history = (host = "lab-host-01") => Array.from({ length: 30 }, (_, i) => event(at(i % 5, 9 + (i % 2), i), host, i));
const burst = (count: number, day = 6, hour = 10, host = "lab-host-01") =>
  Array.from({ length: count }, (_, i) => event(at(day, hour, i % 60), host, i));
/** Feeds events one at a time, as ingest does, and returns the position of each flagged event. */
function replay(volume: HostVolume, events: ReturnType<typeof event>[]) {
  return events.flatMap((e, i) => {
    const fired = volume.signal(e).length > 0;
    volume.add(e);
    return fired ? [i + 1] : [];
  });
}
function learned(events: ReturnType<typeof event>[]) {
  const volume = new HostVolume();
  for (const e of events) volume.add(e);
  return volume;
}

test("a host burst is flagged once per UTC hour, on the event that crosses the limit", () => {
  assert.deepEqual(replay(learned(history()), burst(40)), [14]);
  assert.deepEqual(replay(learned(history()), burst(13)), [], "at the limit is not above it");
  const volume = learned([...history(), ...burst(13)]);
  const [signal] = volume.signal(burst(14)[13]);
  assert.deepEqual([signal.engine, signal.title, signal.score], ["behavior", TITLE, 30]);
  assert.match(signal.detail, /^14 events in this UTC hour\. The busiest earlier hour in 30 events over 5 days held 3\./);
});

test("host volume needs an established history of the same host, earlier in time and within 30 days", () => {
  assert.deepEqual(replay(learned(history().slice(0, 19)), burst(40)), [], "too few events");
  assert.deepEqual(replay(learned(burst(30, 5, 9)), burst(99)), [], "too few days");
  assert.deepEqual(replay(learned(history("lab-host-02")), burst(40)), [], "another host is not history");
  assert.deepEqual(replay(learned(history()), burst(40, 6, 10, "LAB-HOST-01")), [14], "host names ignore case");
  assert.deepEqual(replay(learned(history()), burst(40, 45)), [], "stale history is ignored");
  const later = learned(Array.from({ length: 30 }, (_, i) => event(at(7 + i % 5, 9 + (i % 2), i))));
  assert.deepEqual(replay(later, burst(40)), [], "later hours are not history");
  for (const host of ["unknown", "-", ""]) assert.deepEqual(replay(learned(history(host)), burst(40, 6, 10, host)), []);
  assert.deepEqual(replay(learned([...history(), ...burst(50, 3, 2)]), burst(99)), [], "a known batch job raises the limit");
});

test("counts survive storage: reloading them gives the same result as counting every event", () => {
  // Deterministic pseudo-random history, stored and reloaded at a random point.
  let seed = 7, fired = 0;
  const next = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
  for (let round = 0; round < 60; round++) {
    const past = Array.from({ length: 10 + next(60) }, () => event(at(next(6), next(24), next(60)))), cut = next(past.length);
    const reloaded = new HostVolume(learned(past.slice(0, cut)).additions());
    for (const e of past.slice(cut)) reloaded.add(e);
    const expected = replay(learned(past), burst(60));
    assert.deepEqual(replay(reloaded, burst(60)), expected, "round " + round);
    fired += expected.length;
  }
  assert.ok(fired > 20, "the comparison covers firing cases, got " + fired);
});

const api = (owner: string) => async (path: string, data?: object, method = data ? "POST" : "GET") => {
  const handler = { GET, POST, DELETE }[method as "GET" | "POST" | "DELETE"];
  const r = await handler(new Request("https://example.test/api/" + path, { method,
    headers: { "oai-authenticated-user-id": owner, "content-type": "application/json" }, body: data ? JSON.stringify(data) : undefined }));
  return { status: r.status, body: await r.json() as Row };
};
const input = (timestamp: string, key: string, n = 0) => ({ timestamp, host: "lab-host-01", source: "windows", action: "network",
  user: "service-" + (n % 7), message: "synthetic " + key, idempotency_key: key });
type Count = [sample: number, host: string, hour: string, n: number];
const order = (list: Count[]) => list.sort((a, b) => String(a) < String(b) ? -1 : 1);
async function stored(owner: string) {
  const found = await rows("SELECT * FROM host_days WHERE owner=?", owner);
  return order(found.flatMap(r => Array.from({ length: 24 }, (_, h) => [r.sample, r.host, `${r.day}T${String(h).padStart(2, "0")}`, r["h" + h]] as Count)
    .filter(c => c[3] > 0)));
}
/** What the counters should hold, recounted from the stored events. */
async function expected(owner: string) {
  const counts = new Map<string, Count>();
  for (const e of await rows("SELECT host,timestamp,sample FROM events WHERE owner=?", owner)) {
    if (!hostKey(e.host)) continue;
    const count: Count = [e.sample, hostKey(e.host), e.timestamp.slice(0, 13), 1], seen = counts.get(count.slice(0, 3).join("|"));
    if (seen) seen[3]++;
    else counts.set(count.slice(0, 3).join("|"), count);
  }
  return order([...counts.values()]);
}

test("ingest flags a host burst across batches, counts retries once and keeps workspaces apart", async () => {
  const a = api("host-volume-a"), b = api("host-volume-b");
  const past = Array.from({ length: 30 }, (_, i) => input(at(i % 5, 9 + (i % 2), i), "host-past-" + i, i));
  const now = Array.from({ length: 20 }, (_, i) => input(at(6, 10, i), "host-now-" + i, i));
  assert.equal((await a("ingest", { events: past })).body.ingested, 30);
  // Sent while only workspace A has a quiet history, so a leaked history would flag this burst.
  assert.equal((await b("ingest", { events: now })).body.ingested, 20);
  assert.equal((await a("ingest", { events: now.slice(0, 9) })).body.ingested, 9);
  // A full retry and a mixed retry must not raise the counts.
  assert.equal((await a("ingest", { events: now.slice(0, 9) })).body.duplicates, 9);
  const mixed = (await a("ingest", { events: now })).body;
  assert.deepEqual([mixed.ingested, mixed.duplicates, mixed.alerts], [11, 9, 0]);
  const flagged = async (call: typeof a) => ((await call("events?scope=live&limit=100&q=host-now")).body.events as Row[])
    .filter(e => (typeof e.evidence === "string" ? JSON.parse(e.evidence) as Row[] : e.evidence).some((x: Row) => x.title === TITLE)).map(e => e.message);
  assert.deepEqual(await flagged(a), ["synthetic host-now-13"]);
  assert.deepEqual(await flagged(b), [], "another workspace has no history for this host");
  assert.deepEqual(await stored("host-volume-a"), await expected("host-volume-a"));
});

test("rejected input and missing hosts add no counts, and hours past the baseline are dropped", async () => {
  const owner = "host-volume-c", call = api(owner);
  assert.equal((await call("ingest", { events: [input(at(0, 9), "ok"), { timestamp: "bad", message: "x" }] })).status, 400);
  assert.deepEqual(await stored(owner), []);
  await call("ingest", { events: [{ timestamp: at(0, 9), message: "synthetic event without a host" }] });
  assert.deepEqual(await stored(owner), []);
  const daysAgo = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();
  const hours = async () => (await stored(owner)).map(c => c[2]);
  await call("ingest", { events: [input(daysAgo(45), "old")] });
  assert.deepEqual(await hours(), [daysAgo(45).slice(0, 13)]);
  const recent = daysAgo(2);
  await call("ingest", { events: [input(recent, "current")] });
  assert.deepEqual(await hours(), [recent.slice(0, 13)]);
  // A wrong clock on one event must not remove current history.
  await call("ingest", { events: [input("2099-01-01T00:00:00.000Z", "future")] });
  assert.deepEqual(await hours(), [recent.slice(0, 13), "2099-01-01T00"]);
  assert.equal((await call("ingest", { events: [input("+010000-01-01T00:00:00.000Z", "far")] })).status, 201, "an extended year is accepted");
});

test("sample counts stay separate and are removed with the samples", async () => {
  const owner = "host-volume-d", call = api(owner);
  assert.equal((await call("samples", {})).status, 201);
  await call("ingest", { events: [input(at(0, 9), "live-1")] });
  assert.deepEqual(await stored(owner), await expected(owner));
  assert.ok((await stored(owner)).some(c => c[0] === 1));
  assert.equal((await call("samples", undefined, "DELETE")).status, 200);
  assert.deepEqual((await stored(owner)).map(c => [c[0], c[3]]), [[0, 1]]);
});

test("the full evaluation pipeline scores host volume, and the window pipeline does not", () => {
  const fixtures = [...history(), ...burst(20)].map((e, i) => ({ label: false, sequence: "host",
    event: { timestamp: e.timestamp, host: e.host, user: e.user, source: "windows", action: "network", message: "synthetic " + i } }));
  const seen = (pipeline: "full" | "window") => evaluate(fixtures, { pipeline }).rows.filter(r => r.title === TITLE).length;
  assert.equal(seen("full"), 1);
  assert.equal(seen("window"), 0);
});
