import test from "node:test";
import assert from "node:assert/strict";
import type { Row } from "./api-types";
import { clusterBootstrap, evaluate, EvaluationInputError, precisionAt, wilson } from "../lib/evaluation";
import { POST } from "../app/api/[...path]/route";
import { component } from "../lib/engine";

// Synthetic fixtures only. Hosts, accounts and commands are invented.
const at = (day: number, hour: number, minute = 0) => new Date(Date.UTC(2026, 2, 2 + day, hour, minute)).toISOString();
const proc = (timestamp: string, fields: Record<string, unknown> = {}) => ({ timestamp, source: "windows", action: "process",
  host: "lab-host-01", user: "analyst", process: "notepad.exe", message: "synthetic", ...fields });
const close = (actual: number | null, expected: number) => assert.ok(actual !== null && Math.abs(actual - expected) < 1e-4, actual + " ≠ " + expected);

// Five weekdays of ordinary activity, then a three-stage incident on day 7.
function scenario() {
  const warm = Array.from({ length: 25 }, (_, i) => ({ sequence: "lab", warmup: true, event: proc(at(i % 5, 9 + (i % 3), i)) }));
  const incident = [
    { label: true, family: "execution", incident: "inc-1", techniques: ["T1059.001"],
      event: proc(at(7, 3), { process: "powershell.exe", command: "powershell.exe -enc AAAA" }) },
    { label: true, family: "credential", incident: "inc-1", techniques: ["T1003"],
      event: proc(at(7, 4), { command: "mimikatz sekurlsa::logonpasswords" }) },
    { label: true, family: "lateral", incident: "inc-1", techniques: ["T1021"],
      event: proc(at(7, 5), { command: "psexec.exe \\\\lab-host-02 cmd" }) },
  ];
  const ordinary = { label: false, event: proc(at(7, 10)) };
  return [...warm, ...incident, ordinary].map(f => ({ sequence: "lab", ...f }));
}

test("interval and prevalence helpers match independently computed values", () => {
  const [lo, hi] = wilson(97, 100)!;
  close(lo, 0.9155); close(hi, 0.9897);
  assert.deepEqual(wilson(0, 50)!.map(v => +v.toFixed(4)), [0, 0.0713]);
  assert.deepEqual(wilson(50, 50)!.map(v => +v.toFixed(4)), [0.9287, 1]);
  assert.equal(wilson(0, 0), null);
  close(precisionAt(0.001, 0.9, 0.001), 0.4739);
  close(precisionAt(0.01, 0.9, 0.001), 0.9009);
  close(precisionAt(0.05, 0.9, 0.001), 0.9793);
  assert.equal(precisionAt(0.01, null, 0.001), null);
});

test("cluster bootstrap is seeded, bounded and resamples whole clusters", () => {
  const clusters = [{ tp: 9, fp: 0, fn: 1, tn: 90 }, { tp: 5, fp: 2, fn: 5, tn: 88 }, { tp: 10, fp: 1, fn: 0, tn: 89 }];
  const a = clusterBootstrap(clusters, 500, 7)!, b = clusterBootstrap(clusters, 500, 7)!;
  assert.deepEqual(a, b, "same seed, same intervals");
  assert.notDeepEqual(a, clusterBootstrap(clusters, 500, 8));
  for (const key of ["precision", "recall", "f1"] as const) {
    const [lo, hi] = a[key]!;
    assert.ok(lo! >= 0 && lo! <= hi! && hi! <= 1);
  }
  // Recall per cluster is 0.9, 0.5 and 1.0, so cluster resampling must span that spread.
  assert.ok(a.recall![0]! <= 0.8 && a.recall![1]! >= 0.95);
  assert.equal(clusterBootstrap(clusters, 0, 7), null);
});

test("full replay measures behaviour baselines and multi-stage chains that the window pipeline cannot", () => {
  const window = evaluate(scenario());
  const full = evaluate(scenario(), { pipeline: "full" });
  assert.equal(window.pipeline, "window");
  assert.equal(full.warmupRows, 25);
  assert.equal(full.total, 4, "warm-up rows are replayed but never scored");
  assert.ok(!window.rows.some(r => r.engines.includes("behavior") || r.engines.includes("chain")));
  assert.deepEqual(full.rows.map(r => r.index), [25, 26, 27, 28]);
  assert.deepEqual(full.rows.map(r => r.engines.includes("chain")), [false, false, true, false], "only the third stage links to the first two");
  assert.ok(full.rows[0].engines.includes("behavior"), "03:00 activity is unusual for this account");
  assert.deepEqual(full.incidents, { links: 2, linkPrecision: 1, unlabeledLinks: 0, qualifying: 1, recall: 1 });
  assert.deepEqual([full.tp, full.fp, full.fn, full.tn], [3, 0, 0, 1]);
});

test("incident metrics count links to a different incident against precision", () => {
  const fixtures = scenario().map(f => f.event.timestamp === at(7, 4) ? { ...f, incident: "inc-2" } : f);
  const r = evaluate(fixtures, { pipeline: "full" });
  assert.equal(r.incidents.links, 2);
  assert.equal(r.incidents.linkPrecision, 0.5);
  assert.equal(r.incidents.qualifying, 0, "inc-1 now has two stages and two tactics");
});

test("ablation removes a component at its source, including what depends on it", () => {
  const base = evaluate(scenario(), { pipeline: "full" });
  const noRules = evaluate(scenario(), { pipeline: "full", disable: ["rules"] });
  assert.equal(noRules.tp, 0, "without rules no stage alerts, so no chain forms either");
  assert.ok(!noRules.rows.some(r => r.engines.includes("rules") || r.engines.includes("chain")));
  const noChain = evaluate(scenario(), { pipeline: "full", disable: ["chain"] });
  assert.equal(noChain.incidents.links, 0);
  assert.equal(noChain.tp, base.tp);
  assert.deepEqual(noChain.disabled, ["chain"]);
  // The flow classifier and command model share an evidence label but are separate components.
  assert.equal(component({ engine: "ml", title: "Network flow needs review", detail: "", score: 45 }), "flow");
  assert.equal(component({ engine: "ml", title: "Command resembles known attack commands", detail: "", score: 45 }), "ml");
  assert.throws(() => evaluate(scenario(), { disable: ["unknown"] }), EvaluationInputError);
  assert.throws(() => evaluate(scenario(), { pipeline: "everything" as never }), EvaluationInputError);
});

test("families report rates only with enough rows, and warm-up rows need a sequence and no label", () => {
  const many = Array.from({ length: 30 }, (_, i) => ({ label: true, family: "audit-clear",
    event: { source: "windows", EventID: 1102, message: "synthetic " + i } }));
  const few = [{ label: true, family: "rare", event: { message: "quiet synthetic" } }];
  const r = evaluate([...many, ...few]);
  assert.equal(r.families["audit-clear"].countsOnly, false);
  assert.equal(r.families["audit-clear"].recall, 1);
  assert.deepEqual(r.families.rare, { tp: 0, fp: 0, fn: 1, tn: 0, countsOnly: true, recall: null, recallInterval: null, falsePositivesPer10000: null });
  assert.throws(() => evaluate([{ warmup: true, event: proc(at(0, 9)) }, { label: false, event: proc(at(0, 10)) }]), /Warm-up rows need a sequence/);
  assert.throws(() => evaluate([{ warmup: true, sequence: "s", event: proc(at(0, 9)) }]), /At least one fixture must be scored/);
  assert.throws(() => evaluate([{ event: proc(at(0, 9)) }]), /Invalid label/);
  assert.equal(evaluate([{ label: false, event: proc(at(0, 9)) }], { rows: false }).rows.length, 0);
});

test("the 500-fixture API limit stays, and the benchmark API accepts pipeline and ablation options", async () => {
  assert.throws(() => evaluate(Array(501).fill({ label: false, event: { message: "x" } })), /between 1 and 500/);
  assert.equal(evaluate(Array(501).fill({ label: false, event: { message: "x" } }), {}, 1000).total, 501);
  const call = async (body: object) => {
    const r = await POST(new Request("https://example.test/api/benchmarks", { method: "POST",
      headers: { "oai-authenticated-user-id": "harness-api", "content-type": "application/json" }, body: JSON.stringify(body) }));
    return { status: r.status, body: await r.json() as Row };
  };
  const ok = await call({ dataset: "Synthetic harness check", fixtures: scenario(), pipeline: "full", disable: ["ml"] });
  assert.equal(ok.status, 200);
  assert.deepEqual([ok.body.pipeline, ok.body.disabled, ok.body.incidents.recall], ["full", ["ml"], 1]);
  assert.equal((await call({ fixtures: scenario(), pipeline: "bogus" })).status, 400);
  const smoke = await call({});
  assert.equal(smoke.body.pipeline, "window", "the default stays the ten-minute pipeline");
});
