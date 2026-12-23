import test from "node:test";
import assert from "node:assert/strict";
import { analyze, normalize } from "../lib/engine";
import { CHAIN_HOURS, chainLinks, chainSignal, tacticsFor, type PriorAlert } from "../lib/chains";
import { GET, POST } from "../app/api/[...path]/route";
import type { Row } from "./api-types";

// Synthetic three-stage sequence on one lab host: execution, credential access, lateral movement.
const at = (hours: number) => new Date(Date.UTC(2026, 1, 2, 8) + hours * 3_600_000).toISOString();
const event = (fields: Record<string, unknown>, sample = false) => normalize({ source: "windows", action: "process",
  host: "lab-host-07", user: "operator", process: "cmd.exe", message: "synthetic chain", ...fields }, sample);
const prior = (id: string, hours: number, techniques: string[], extra: Partial<PriorAlert> = {}): PriorAlert =>
  ({ id, title: "Fixture " + id, timestamp: at(hours), host: "lab-host-07", user: "operator", techniques, sample: false, ...extra });

test("techniques map to ATT&CK tactics, including sub-techniques through their parent", () => {
  assert.deepEqual([...tacticsFor(["T1059.001"])], ["execution"]);
  assert.deepEqual([...tacticsFor(["T1003", "T1110.003"])], ["credential-access"]);
  assert.equal(tacticsFor(["T9999"]).size, 0);
});

test("a chain needs three related alerts across three tactics", () => {
  const e = event({ timestamp: at(30) });
  assert.deepEqual(chainSignal(e, ["T1021"], [prior("a", 0, ["T1059.001"])]), [], "two alerts are not a chain");
  assert.deepEqual(chainSignal(e, ["T1003"], [prior("a", 0, ["T1003"]), prior("b", 1, ["T1110"])]), [],
    "three alerts in one tactic are not a multi-stage chain");
  assert.ok(tacticsFor(["T1053.005"]).size >= 3);
  assert.deepEqual(chainSignal(e, ["T1053.005"], [prior("a", 0, ["T1053.005"]), prior("b", 1, ["T1053"]), prior("c", 2, ["T1053.005"])]), [],
    "one repeated technique is not a chain, even when it belongs to three tactics");
  const [signal] = chainSignal(e, ["T1021"], [prior("a", 0, ["T1059.001"]), prior("b", 2, ["T1003"])]);
  assert.equal(signal.title, "Multi-stage activity across related alerts");
  assert.match(signal.detail, /2 earlier alert\(s\) within 30 hour\(s\)/);
  assert.match(signal.detail, /credential-access, execution, lateral-movement/);
  assert.match(signal.detail, /Fixture a at .* \(shared host lab-host-07, shared account operator\)/);
  assert.match(signal.detail, /Confirm the sessions are related/);
});

test("links stay inside scope, the window and shared identities, and explain each reason", () => {
  const e = event({ timestamp: at(30) });
  const links = chainLinks(e, [
    prior("same-host", 1, ["T1003"], { user: "someone-else" }),
    prior("same-account", 2, ["T1003"], { host: "lab-host-08" }),
    prior("unrelated", 3, ["T1003"], { host: "lab-host-09", user: "other" }),
    prior("sample", 4, ["T1003"], { sample: true }),
    prior("too-old", 30 - CHAIN_HOURS - 1, ["T1003"]),
    prior("later", 31, ["T1003"]),
    prior("missing", 5, ["T1003"], { host: "unknown", user: "-" }),
  ]);
  assert.deepEqual(links.map(l => [l.id, l.reasons]), [
    ["same-host", ["shared host lab-host-07"]], ["same-account", ["shared account operator"]]]);
  const anonymous = event({ timestamp: at(30), host: "unknown", user: "" });
  assert.deepEqual(chainLinks(anonymous, [prior("missing", 5, ["T1003"], { host: "unknown", user: "" })]), [],
    "absent identifiers never link records");
});

test("behaviour-only findings do not join chains and the chain lifts risk with explicit evidence", () => {
  const history = [prior("a", 0, ["T1059.001"]), prior("b", 2, ["T1003"])];
  const quiet = analyze(event({ timestamp: at(3), process: "notepad.exe" }), [], [], [], history);
  assert.ok(!quiet.evidence.some(e => e.engine === "chain"));
  const lateral = analyze(event({ timestamp: at(3), command: "psexec.exe \\\\lab-host-08 cmd" }), [], [], [], history);
  assert.ok(lateral.evidence.some(e => e.engine === "chain"));
  assert.equal(lateral.risk, 83, "strongest evidence plus three for multiple engines");
});

test("ingest links alerts across batches and within a batch for the same workspace scope", async () => {
  const owner = "chain-ingest";
  const call = async (url: string, data?: object) => {
    const r = await (data ? POST : GET)(new Request("https://example.test/api/" + url, { method: data ? "POST" : "GET",
      headers: { "oai-authenticated-user-id": owner, "content-type": "application/json" }, body: data ? JSON.stringify(data) : undefined }));
    return r.json() as Promise<Row>;
  };
  const base = { source: "windows", action: "process", host: "lab-host-07", user: "operator", process: "cmd.exe" };
  assert.equal((await call("ingest", { events: [{ ...base, timestamp: at(0), process: "powershell.exe", command: "powershell.exe -enc AAAA",
    message: "synthetic stage one", idempotency_key: "chain-1" }] })).alerts, 1);
  const second = await call("ingest", { events: [
    { ...base, timestamp: at(5), command: "mimikatz sekurlsa::logonpasswords", message: "synthetic stage two", idempotency_key: "chain-2" },
    { ...base, timestamp: at(9), command: "psexec.exe \\\\lab-host-08 cmd", message: "synthetic stage three", idempotency_key: "chain-3" }] });
  assert.equal(second.alerts, 2);
  const stored = (await call("events?scope=live&q=stage+three")).events[0];
  const evidence = typeof stored.evidence === "string" ? JSON.parse(stored.evidence) : stored.evidence;
  const chain = evidence.find((e: Row) => e.engine === "chain");
  assert.ok(chain, "third stage carries chain evidence");
  assert.match(chain.detail, /2 earlier alert\(s\) within 9 hour\(s\)/);
  const unrelated = await call("ingest", { events: [{ ...base, host: "lab-host-50", user: "visitor", timestamp: at(10),
    command: "psexec.exe \\\\lab-host-51 cmd", message: "synthetic unrelated", idempotency_key: "chain-4" }] });
  const other = (await call("events?scope=live&q=unrelated")).events[0];
  assert.equal(unrelated.alerts, 1);
  assert.ok(!(typeof other.evidence === "string" ? JSON.parse(other.evidence) : other.evidence).some((e: Row) => e.engine === "chain"));
});
