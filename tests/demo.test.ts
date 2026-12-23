import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { demoEvents } from "../demo/events";
import { sampleEvents } from "../lib/samples";
import { ingest } from "../lib/server/ingest";
import { GET } from "../app/api/[...path]/route";
import type { Row } from "./api-types";

const VOLUME = "Unusual event volume on this host";
/** Loads both sets in the order the browser demo uses, for a chosen clock. */
async function seed(owner: string, now: number) {
  const session = { owner, actor: owner, role: "owner" as const };
  await ingest(session, demoEvents(now), true);
  await ingest(session, sampleEvents(now), true);
  return async (path: string) => {
    const response = await GET(new Request("https://example.test/api/" + path, { headers: { "oai-authenticated-user-id": owner } }));
    assert.equal(response.status, 200, path);
    return response.json() as Promise<Row>;
  };
}
// The busy period depends on the clock, so cover both ends of an hour and a UTC day.
const clocks = ["2026-05-13T10:30:00.000Z", "2026-05-13T10:00:00.000Z", "2026-05-13T10:59:59.999Z", "2026-05-13T00:00:00.000Z",
  "2026-05-13T01:00:00.000Z", "2026-03-01T00:20:00.000Z", "2026-12-31T23:59:59.000Z"];

test("the browser demo shows a busy host and both kinds of weak link at any time of day", async () => {
  for (const [i, clock] of clocks.entries()) {
    const get = await seed("demo-clock-" + i, Date.parse(clock));
    const { alerts, total } = await get("alerts?limit=100") as { alerts: Row[]; total: number };
    assert.equal(total, 19, clock);
    const busy = alerts.filter(a => a.evidence.some((e: Row) => e.title === VOLUME));
    assert.deepEqual(busy.map(a => [a.host, a.title]), [["WIN-FILE-04", "Network sensor alert"]], clock);
    assert.match(busy[0].evidence.find((e: Row) => e.title === VOLUME).detail,
      /^12 events in this UTC hour\. The busiest earlier hour in 20 events over [56] days held 1\./, clock);

    // The same command on two computers: only the one a document started stands out.
    const identity = (await get("events?limit=100&q=whoami")).events as Row[];
    assert.deepEqual(identity.map(e => [e.host, e.risk]).sort(), [["WIN-HR-05", 45], ["WIN-IT-06", 0]], clock);
    const opened = alerts.find(a => a.title === "Document program started a command tool")!;
    const { root } = await get("tree/" + opened.event_id);
    assert.deepEqual([root.name, root.children[0].name, root.children[0].children[0].children.map((c: Row) => c.name)],
      ["explorer", "winword", ["whoami", "powershell"]], clock);

    const graph = await get("graph/" + busy[0].id);
    const node = new Map<string, Row>(graph.nodes.map((n: Row) => [n.id, n]));
    const kinds = graph.edges.map((e: Row) => [[e.from, e.to].map(id => node.get(id)!.host).sort().join(" "),
      e.reasons.map((r: Row) => r.type).join("+")].join(": "));
    assert.ok(kinds.includes("WIN-FILE-04 WIN-FIN-01: source_ip"), clock + " " + kinds);
    assert.ok(kinds.includes("WIN-FILE-04 WIN-HR-05: file_hash"), clock + " " + kinds);
    // The README sends visitors to this alert first, so a dashed link must appear there too.
    const guided = alerts.find(a => a.title === "Successful login after repeated failures")!;
    const first = await get("graph/" + guided.id);
    assert.ok(first.edges.some((e: Row) => [e.from, e.to].includes(guided.id) && e.reasons.every((r: Row) => r.type === "source_ip")), clock);
  }
});

test("demo events lie in the past, stay clearly synthetic and leave the shared samples alone", async () => {
  for (const clock of clocks) {
    const now = Date.parse(clock), rows: Row[] = demoEvents(now);
    assert.ok(rows.every(r => Date.parse(r.timestamp) < now), clock);
    for (const field of ["src_ip", "ipAddress", "sender_ip", "ClientIP"]) assert.ok(rows.every(r => !r[field] || /^(192\.0\.2|198\.51\.100)\./.test(r[field])), field);
    // Only reserved names, so no address or domain can belong to anyone.
    const names = rows.flatMap(r => [r.userPrincipalName, r.sender, r.recipient, r.reply_to, r.QueryName, r.UserId]).filter(Boolean);
    assert.ok(names.length > 30 && names.every(n => n.endsWith(".example")), names.find(n => !n.endsWith(".example")));
    const shared: Row[] = sampleEvents(now);
    for (const field of ["host", "user"]) assert.ok(!rows.some(r => r[field] && shared.some(s => s[field] === r[field])), field);
  }
});

test("the demo tells one incident from email to cloud, adds up small warnings and gives the rule templates something to find", async () => {
  const get = await seed("demo-story", Date.now());
  const { incidents } = await get("incidents?scope=sample");
  const lee = incidents.find((i: Row) => i.people.includes("lee.morgan"));
  assert.deepEqual([lee.alerts, lee.computers], [5, ["WIN-SALES-07"]]);
  const story = await get("incidents/" + lee.id);
  assert.match(story.summary, /^The first alert is “Sender domain imitates your own”/);
  assert.match(story.lines.at(-1).what, /changed a setting in Microsoft 365/);
  const { entities } = await get("entities?scope=sample"), robin = entities.find((e: Row) => e.name === "robin.kerr");
  assert.equal(robin.alerts, 0);
  assert.equal(robin.reasons.length, 4);
  assert.ok(robin.score >= 55 && robin.score < 75, String(robin.score));
  const tools = (await get("events?scope=sample&q=anydesk.exe")).events as Row[];
  assert.deepEqual(tools.map(e => e.host).sort(), ["WIN-IT-06", "WIN-SALES-07"]);
});

test("the counts shown to visitors match the demo data", async () => {
  const get = await seed("demo-counts", Date.parse(clocks[0]));
  const { totals, open } = await get("overview?scope=sample");
  assert.deepEqual([totals.events, open.total, totals.hosts], [129, 19, 9]);
  const read = (path: string) => readFileSync(path, "utf8");
  assert.ok(read("README.md").includes(`**${totals.events} synthetic events, ${open.total} alerts and ${totals.hosts} hosts**`));
  assert.ok(read("demo/index.html").includes(`Preparing ${totals.events} synthetic events`));
  assert.ok(read("demo/index.html").includes(`triage ${open.total} alerts`));
  assert.ok(read("scripts/build-demo.mjs").includes(`'${totals.events} synthetic events. Explore an alert`));
});
