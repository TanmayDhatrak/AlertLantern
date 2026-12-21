import test from "node:test";
import assert from "node:assert/strict";
import { analyze, normalize } from "../lib/engine";
import { BaselineIndex } from "../lib/server/baseline-index";
import { behaviorSignals, BASELINE_DAYS, MIN_HISTORY } from "../lib/behavior";
import { GET, POST } from "../app/api/[...path]/route";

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
    return r.json() as Promise<any>;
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
  const engines = (typeof stored.evidence === "string" ? JSON.parse(stored.evidence) : stored.evidence).map((e: any) => e.title).sort();
  assert.deepEqual(engines, ["Account active on an unfamiliar host", "Activity outside this account's usual hours"]);
});
