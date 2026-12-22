import test from "node:test";
import assert from "node:assert/strict";
import { analyze, normalize } from "../lib/engine";
import { BaselineIndex } from "../lib/server/baseline-index";
import { behaviorSignals, BASELINE_DAYS, MIN_HISTORY } from "../lib/behavior";
import { GET, POST } from "../app/api/[...path]/route";
import type { Row } from "./api-types";

// Synthetic history: one account working 09:00-11:00 UTC on lab-host-01 over five days.
const day = (d: number, hour: number, minute = 0) =>
  new Date(Date.UTC(2026, 0, 5 + d, hour, minute)).toISOString();
function event(fields: Record<string, unknown>, sample = false) {
  return normalize({ source: "windows", host: "lab-host-01", user: "analyst", action: "process",
    process: "C:\\Windows\\System32\\notepad.exe", message: "synthetic", ...fields }, sample);
}
function workdays(count = 25, sample = false) {
  return Array.from({ length: count }, (_, i) => event({ timestamp: day(i % 5, 9 + (i % 3), i) }, sample));
}
const titles = (fields: Record<string, unknown>, history = workdays()) =>
  behaviorSignals(event(fields), history).map(s => s.title).sort();

test("indexed intake preserves evidence and skips unrelated history", () => {
  const mixed = [...workdays(), ...workdays().map(e => ({...e, user: "other", host: "LAB-HOST-02"})),
    ...workdays().map(e => ({...e, user: "unrelated", host: "elsewhere"}))];
  const index = new BaselineIndex(mixed);
  const both = event({timestamp: day(6, 3), user: "ANALYST", process: "new.exe"});
  const cross = event({timestamp: day(6, 3), host: "lab-host-02", process: "new.exe"});
  assert.equal(index.forEvent(both).length, 25, "a row matching both keys is visited once");
  assert.equal(index.forEvent(cross).length, 50, "include the account and the other host");
  const sameBatch = event({timestamp: day(5, 7), host: "lab-host-02", process: "new.exe"});
  index.add(sameBatch);
  mixed.push(sameBatch);
  for (const probe of [both, cross, event({timestamp: day(1, 10)}), event({timestamp: day(6, 3)}, true)]) {
    assert.deepEqual(behaviorSignals(probe, index.forEvent(probe)), behaviorSignals(probe, mixed));
  }
  assert.equal(new BaselineIndex([]).forEvent(cross).length, 0, "requests never share the index");
});

test("ordinary activity matching the account and host history raises no behaviour signal", () => {
  assert.deepEqual(titles({ timestamp: day(6, 10, 30) }), []);
});

test("cold start: too few events or too few days never produce a baseline signal", () => {
  const few = workdays(MIN_HISTORY - 1);
  assert.deepEqual(titles({ timestamp: day(6, 3), host: "lab-host-99", process: "x.exe" }, few), []);
  const oneDay = Array.from({ length: 40 }, (_, i) => event({ timestamp: day(0, 9, i) }));
  assert.deepEqual(titles({ timestamp: day(1, 3), host: "lab-host-99", process: "x.exe" }, oneDay), []);
});

test("unusual hour, unfamiliar host and first-seen process are each explained", () => {
  assert.deepEqual(titles({ timestamp: day(6, 3) }), ["Activity outside this account's usual hours"]);
  assert.deepEqual(titles({ timestamp: day(6, 10), host: "lab-host-02", action: "authentication", process: "" }),
    ["Account active on an unfamiliar host"]);
  const [processSignal] = behaviorSignals(event({ timestamp: day(6, 10), process: "D:\\Tools\\unknown-tool.exe" }), workdays());
  assert.equal(processSignal.title, "First-seen process on this host");
  assert.match(processSignal.detail, /unknown-tool\.exe is absent from 25 process events over 5 days/);
});

test("adjacent hours count as usual, and process names compare without paths or case", () => {
  assert.deepEqual(titles({ timestamp: day(6, 12) }), []);
  assert.deepEqual(titles({ timestamp: day(6, 10), process: "NOTEPAD.EXE" }), []);
});

test("baselines stay inside scope, account, host and time", () => {
  const samples = workdays(25, true);
  assert.deepEqual(titles({ timestamp: day(6, 3) }, samples), [], "sample history never profiles live events");
  const other = workdays().map(e => ({ ...e, user: "someone-else" }));
  assert.deepEqual(titles({ timestamp: day(6, 3), process: "" }, other).filter(t => !t.includes("process")), []);
  const future = workdays().map(e => ({ ...e, timestamp: day(9, 10) }));
  assert.deepEqual(titles({ timestamp: day(6, 3) }, future), [], "later events are not history");
  const stale = workdays().map(e => ({ ...e, timestamp: new Date(Date.parse(e.timestamp) - (BASELINE_DAYS + 7) * 86_400_000).toISOString() }));
  assert.deepEqual(titles({ timestamp: day(6, 3) }, stale), [], "history older than the baseline period is ignored");
});

test("behaviour evidence alone stays below the alert threshold but adds context to a rule match", () => {
  const odd = analyze(event({ timestamp: day(6, 3), host: "lab-host-02", process: "x.exe" }), [], [], workdays());
  // The new host has no process history of its own, so only the account baseline speaks.
  assert.deepEqual(odd.evidence.filter(e => e.engine === "behavior").map(e => e.title).sort(),
    ["Account active on an unfamiliar host", "Activity outside this account's usual hours"]);
  assert.ok(odd.risk < 55, "baseline deviations alone do not open an alert");
  const encoded = analyze(event({ timestamp: day(6, 3), process: "powershell.exe", command: "powershell.exe -enc AAAA" }), [], [], workdays());
  assert.ok(encoded.evidence.some(e => e.engine === "rules") && encoded.evidence.some(e => e.engine === "behavior"));
  assert.ok(encoded.risk >= 55);
});

test("ingest builds baselines from stored history of the same workspace and scope", async () => {
  const owner = "behavior-ingest";
  const call = async (url: string, data?: object) => {
    const init = { method: data ? "POST" : "GET", headers: { "oai-authenticated-user-id": owner, "content-type": "application/json" },
      body: data ? JSON.stringify(data) : undefined };
    const r = await (data ? POST : GET)(new Request("https://example.test/api/" + url, init));
    return r.json() as Promise<Row>;
  };
  const history = Array.from({ length: 25 }, (_, i) => ({ timestamp: day(i % 5, 9 + (i % 3), i), source: "windows",
    host: "lab-host-01", user: "analyst", action: "process", process: "notepad.exe", message: "synthetic history " + i,
    idempotency_key: "behavior-history-" + i }));
  assert.equal((await call("ingest", { events: history })).ingested, 25);
  const result = await call("ingest", { events: [{ timestamp: day(6, 3), source: "windows", host: "lab-host-02",
    user: "analyst", action: "process", process: "unknown-tool.exe", message: "synthetic late activity",
    idempotency_key: "behavior-late-1" }] });
  assert.equal(result.alerts, 0);
  const stored = (await call("events?scope=live&q=late")).events[0];
  const engines = (typeof stored.evidence === "string" ? JSON.parse(stored.evidence) : stored.evidence).map((e: Row) => e.title).sort();
  assert.deepEqual(engines, ["Account active on an unfamiliar host", "Activity outside this account's usual hours"]);
});

// Data-volume baseline. The workday history has at most 3 events in any 60 minutes, so the limit is
// max(3 × 3, 3 + 10) = 13 and the 14th event of a burst is the first above it.
const VOLUME = "Unusual event volume for this account";
const burst = (count: number, fields: Record<string, unknown> = {}, start = day(6, 10)) =>
  Array.from({ length: count }, (_, i) => event({ timestamp: new Date(Date.parse(start) + i * 60_000).toISOString(),
    action: "authentication", outcome: "success", process: "", ...fields }));
/** Feeds events one at a time, as ingest does, and returns the titles each one received. */
function replay(history: ReturnType<typeof event>[], events: ReturnType<typeof event>[]) {
  const seen = [...history];
  return events.map(e => { const out = behaviorSignals(e, seen).map(s => s.title); seen.push(e); return out; });
}

test("a burst above the account's own busiest hour is flagged once, on the event that crosses the limit", () => {
  const result = replay(workdays(), burst(30));
  const flagged = result.flatMap((titles, i) => titles.includes(VOLUME) ? [i + 1] : []);
  assert.deepEqual(flagged, [14]);
  const [signal] = behaviorSignals(burst(14)[13], [...workdays(), ...burst(13)]).filter(s => s.title === VOLUME);
  assert.match(signal.detail, /^14 events in the last 60 minutes\. The busiest 60 minutes in 25 events over 5 days held 3\./);
  assert.equal(signal.score, 30);
  assert.deepEqual(replay(workdays(), burst(13)).flat().filter(t => t === VOLUME), [], "at the limit is not above it");
});

test("volume needs an established history and compares only the same account, scope and period", () => {
  assert.ok(!replay(workdays(MIN_HISTORY - 1), burst(30)).flat().includes(VOLUME), "too few events");
  const oneDay = Array.from({ length: 40 }, (_, i) => event({ timestamp: day(0, 9, i) }));
  assert.ok(!replay(oneDay, burst(80)).flat().includes(VOLUME), "too few days");
  assert.ok(!replay(workdays(25, true), burst(30)).flat().includes(VOLUME), "sample history never profiles live events");
  const others = burst(30, { user: "someone-else" });
  assert.ok(!replay([...workdays(), ...others], burst(13)).flat().includes(VOLUME), "another account's burst is not counted");
  const spread = burst(30).map((e, i) => ({ ...e, timestamp: new Date(Date.parse(day(6, 10)) + i * 5 * 60_000).toISOString() }));
  assert.ok(!replay(workdays(), spread).flat().includes(VOLUME), "one event every 5 minutes stays at 12 per hour, under the limit");
});

test("a past batch job raises the account's own limit, and a truncated history can only lower it", () => {
  const job = burst(40, {}, day(3, 2));
  assert.ok(!replay([...workdays(), ...job], burst(30)).flat().includes(VOLUME), "the known batch job sets the peak at 40");
  // Ingest keeps the newest rows when it hits its row limit. Removing the oldest rows never raises the peak.
  const full = [...workdays(), ...job].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  for (let cut = 0; cut <= full.length; cut += 5) {
    const kept = full.slice(cut);
    const fired = replay(kept, burst(60)).findIndex(t => t.includes(VOLUME));
    const fullFired = replay(full, burst(60)).findIndex(t => t.includes(VOLUME));
    assert.ok(fired === -1 || fullFired === -1 || fired <= fullFired, "cut " + cut);
  }
});

test("indexed history gives the same volume evidence as the full history", () => {
  const noise = [...workdays().map(e => ({ ...e, user: "other", host: "LAB-HOST-02" })),
    ...workdays().map(e => ({ ...e, user: "unrelated", host: "elsewhere" })),
    ...burst(25, { user: "unrelated", host: "elsewhere" })];
  const full = [...workdays(), ...noise];
  const index = new BaselineIndex(full);
  // The burst moves between the usual host, another account's host and a new host, as one batch would.
  const events = burst(30).map((e, i) => ({ ...e, host: ["lab-host-01", "LAB-HOST-02", "lab-host-77"][i % 3] }));
  let flagged = 0;
  for (const e of events) {
    const indexed = behaviorSignals(e, index.forEvent(e));
    assert.deepEqual(indexed, behaviorSignals(e, full), e.timestamp + " " + e.host);
    if (indexed.some(s => s.title === VOLUME)) flagged++;
    index.add(e);
    full.push(e);
  }
  assert.equal(flagged, 1);
});

type StoredEvent = { message: string; evidence: string | { title: string }[] };
test("ingest flags one event in a high-volume batch, using stored history from the same workspace", async () => {
  const call = async (owner: string, url: string, data?: object) => {
    const init = { method: data ? "POST" : "GET", headers: { "oai-authenticated-user-id": owner, "content-type": "application/json" },
      body: data ? JSON.stringify(data) : undefined };
    const r = await (data ? POST : GET)(new Request("https://example.test/api/" + url, init));
    return r.json() as Promise<{ ingested: number; events: StoredEvent[] }>;
  };
  const row = (timestamp: string, key: string, user = "analyst") => ({ timestamp, source: "windows", host: "lab-host-01", user,
    action: "authentication", outcome: "success", message: "synthetic volume " + key, idempotency_key: key });
  const history = Array.from({ length: 25 }, (_, i) => row(day(i % 5, 9 + (i % 3), i), "volume-history-" + i));
  const batch = Array.from({ length: 20 }, (_, i) => row(new Date(Date.parse(day(6, 10)) + i * 60_000).toISOString(), "volume-burst-" + i));
  const flagged = async (owner: string) => {
    const events = (await call(owner, "events?scope=live&q=volume-burst&limit=100")).events;
    return events.filter(e => (typeof e.evidence === "string" ? JSON.parse(e.evidence) as { title: string }[] : e.evidence)
      .some(x => x.title === VOLUME)).map(e => e.message);
  };
  assert.equal((await call("volume-a", "ingest", { events: history })).ingested, 25);
  assert.equal((await call("volume-a", "ingest", { events: batch })).ingested, 20);
  assert.deepEqual(await flagged("volume-a"), ["synthetic volume volume-burst-13"]);
  // Another workspace sends the same burst without history: no baseline, no flag.
  assert.equal((await call("volume-b", "ingest", { events: batch })).ingested, 20);
  assert.deepEqual(await flagged("volume-b"), []);
});
