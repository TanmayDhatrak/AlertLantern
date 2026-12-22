import test from "node:test";
import assert from "node:assert/strict";
import type { Row } from "./api-types";
import { GET, POST } from "../app/api/[...path]/route";
import { run } from "../lib/server/core";
import { fileHashes, sourceAddress } from "../lib/link-keys";
import { expandGraph, reasons, GRAPH_MAX_NODES, type GraphNode } from "../lib/server/graph";
import { entryLabel, jumpTo, pushEntry, HISTORY_LIMIT } from "../app/drawer-history";
import { edgePath, type Point } from "../app/graph-path";

// Synthetic alerts only. Hosts and accounts are invented.
const t = (hours: number) => new Date(Date.UTC(2026, 3, 6, 8) + hours * 3_600_000).toISOString();
const node = (id: string, hours: number, host: string, user: string, sample = 0): GraphNode =>
  ({ id, title: "Alert " + id, severity: "high", risk: 80, status: "open", host, user, event_timestamp: t(hours), sample, depth: 0 });

test("expansion follows cycles once, records reasons and gaps, and respects scope and time", async () => {
  const all = [node("a", 0, "h1", "u1"), node("b", 2, "h1", "u2"), node("c", 4, "h2", "u2"), node("d", 5, "h2", "u1"),
    node("sample", 1, "h1", "u1", 1), node("late", 80, "h1", "u1"), node("other", 1, "h9", "u9")];
  let calls = 0;
  const graph = await expandGraph(all[0], async (n, exclude) => {
    calls++;
    // Deliberately over-return, including wrong scope, too-late and unrelated alerts, to prove the filter.
    return all.filter(x => !exclude.includes(x.id));
  });
  assert.deepEqual(graph.nodes.map(n => [n.id, n.depth]).sort(), [["a", 0], ["b", 1], ["c", 2], ["d", 1]]);
  assert.ok(calls <= 4, "each node is expanded at most once");
  const edge = (x: string, y: string) => graph.edges.find(e => [e.from, e.to].sort().join() === [x, y].sort().join());
  assert.deepEqual(edge("a", "b")!.reasons, [{ type: "host", value: "h1" }]);
  assert.equal(edge("a", "b")!.gap_minutes, 120);
  assert.deepEqual(edge("a", "d")!.reasons, [{ type: "account", value: "u1" }]);
  assert.ok(edge("b", "c") && edge("c", "d"), "the b-c-d cycle back to a is recorded as edges");
  assert.equal(new Set(graph.edges.map(e => [e.from, e.to].sort().join())).size, graph.edges.length, "no duplicate edges");
  assert.equal(graph.truncated, false);
  assert.deepEqual(graph.unexpanded, ["c"]);
});

test("the node cap truncates and missing identities never link alerts", async () => {
  const many = Array.from({ length: 40 }, (_, i) => node("n" + i, i * 0.1, "shared-host", "user" + i));
  const graph = await expandGraph(many[0], async (n, ex) => many.filter(x => !ex.includes(x.id)));
  assert.equal(graph.nodes.length, GRAPH_MAX_NODES);
  assert.equal(graph.truncated, true);
  assert.deepEqual(reasons({ host: "unknown", user: "-" }, { host: "unknown", user: "-" }), []);
  assert.deepEqual(reasons({ host: "LAB-HOST", user: "" }, { host: "lab-host", user: "" }), [{ type: "host", value: "LAB-HOST" }]);
});

test("drawer history returns to an alert already open instead of growing on cycles", () => {
  const e = (id: string, kind = "alert") => ({ kind, data: { id, title: "Alert " + id } });
  let stack = [e("a")];
  stack = pushEntry(stack, e("b"));
  stack = pushEntry(stack, e("c"));
  stack = pushEntry(stack, e("a"));
  assert.deepEqual(stack.map(x => x.data.id), ["a"], "following a cycle back to the start returns there");
  stack = pushEntry(pushEntry(stack, e("b")), e("x", "event"));
  assert.deepEqual(stack.map(x => x.kind + x.data.id), ["alerta", "alertb", "eventx"]);
  assert.deepEqual(pushEntry(stack, e("b", "event")).length, 4, "same id, different kind is a new entry");
  let long = [e("0")];
  for (let i = 1; i < 20; i++) long = pushEntry(long, e(String(i)));
  assert.equal(long.length, HISTORY_LIMIT);
  assert.deepEqual(jumpTo(stack, 1).map(x => x.data.id), ["a", "b"]);
  assert.equal(jumpTo(stack, 9), stack);
  assert.deepEqual(pushEntry([], e("a")), [], "no history means the drawer is closed");
  assert.equal(entryLabel({ kind: "alert", data: { id: "z", title: "x".repeat(60) } }).length, "alert: ".length + 48);
});

test("the graph API stays within the workspace and scope, explains links and handles missing alerts", async () => {
  const call = async (owner: string, url: string, data?: object) => {
    const r = await (data ? POST : GET)(new Request("https://example.test/api/" + url, { method: data ? "POST" : "GET",
      headers: { "oai-authenticated-user-id": owner, "content-type": "application/json" }, body: data ? JSON.stringify(data) : undefined }));
    return { status: r.status, body: await r.json() as Row };
  };
  const base = { source: "windows", action: "process" };
  const ingest = (owner: string, events: object[]) => call(owner, "ingest", { events });
  await ingest("graph-a", [
    { ...base, timestamp: t(0), host: "lab-host-07", user: "operator", process: "powershell.exe", command: "powershell.exe -enc AAAA", idempotency_key: "g1" },
    { ...base, timestamp: t(3), host: "lab-host-07", user: "builder", command: "schtasks /create /tn x", idempotency_key: "g2" },
    { ...base, timestamp: t(6), host: "lab-host-08", user: "builder", command: "psexec.exe \\\\lab-host-09 cmd", idempotency_key: "g3" },
    { ...base, timestamp: t(100), host: "lab-host-07", user: "operator", command: "mimikatz sekurlsa::x", idempotency_key: "g4" },
    { ...base, timestamp: t(1), host: "lab-host-50", user: "visitor", command: "mimikatz sekurlsa::x", idempotency_key: "g5" },
  ]);
  await ingest("graph-b", [{ ...base, timestamp: t(1), host: "lab-host-07", user: "operator", command: "mimikatz sekurlsa::x", idempotency_key: "b1" }]);
  const alerts = (await call("graph-a", "alerts?scope=live&limit=50")).body.alerts as Row[];
  const root = alerts.find(a => a.host === "lab-host-07" && a.event_timestamp === t(0));
  assert.ok(root, "root alert exists");
  // A sample-scope alert on the same host and account must not appear in a live graph.
  const sampleEvent = "graph-sample-event";
  await run("INSERT INTO events (id,owner,received_at,timestamp,source,host,user,action,outcome,src_ip,dst_ip,process,command,message,raw,sample,risk,severity,techniques,evidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,90,'critical','[]','[]')",
    sampleEvent, "graph-a", t(1), t(1), "windows", "lab-host-07", "operator", "process", "unknown", "", "", "", "", "synthetic sample", "{}");
  await run("INSERT INTO alerts (id,owner,event_id,created_at,title,severity,risk,status,evidence,techniques,summary) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    "graph-sample-alert", "graph-a", sampleEvent, t(1), "Synthetic sample alert", "critical", 90, "open", "[]", "[]", "synthetic");
  // An alert whose event is gone is skipped rather than breaking the graph.
  await run("INSERT INTO alerts (id,owner,event_id,created_at,title,severity,risk,status,evidence,techniques,summary) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    "graph-orphan", "graph-a", "missing-event", t(2), "Orphan", "high", 80, "open", "[]", "[]", "synthetic");

  const graph = await call("graph-a", "graph/" + root.id);
  assert.equal(graph.status, 200, JSON.stringify(graph.body));
  const ids = new Set(graph.body.nodes.map((n: Row) => n.id));
  const hosts = graph.body.nodes.map((n: Row) => n.host + "@" + n.event_timestamp).sort();
  assert.deepEqual(hosts, ["lab-host-07@" + t(0), "lab-host-07@" + t(3), "lab-host-08@" + t(6)]);
  assert.ok(!ids.has("graph-sample-alert") && !ids.has("graph-orphan"));
  assert.ok(graph.body.nodes.every((n: Row) => n.sample === 0));
  const second = graph.body.nodes.find((n: Row) => n.event_timestamp === t(6));
  assert.equal(second.depth, 2, "reached through the shared account of the depth-1 alert");
  const viaAccount = graph.body.edges.find((e: Row) => e.to === second.id || e.from === second.id);
  assert.deepEqual([viaAccount.reasons, viaAccount.gap_minutes], [[{ type: "account", value: "builder" }], 180]);
  assert.deepEqual(graph.body.limits, { hours: 72, depth: 2, per_alert: 10, max_nodes: 25 });
  for (const n of graph.body.nodes) assert.deepEqual(Object.keys(n).sort(),
    ["depth", "event_timestamp", "host", "id", "risk", "sample", "severity", "status", "title", "user"], "nodes carry no event text");

  assert.equal((await call("graph-b", "graph/" + root.id)).status, 404, "another workspace cannot read it");
  assert.equal((await call("graph-a", "graph/missing-alert")).status, 404);
  assert.equal((await call("graph-a", "graph/" + root.id + "/other")).status, 404, "deeper paths stay rejected");
  const sampleGraph = await call("graph-a", "graph/graph-sample-alert");
  assert.deepEqual(sampleGraph.body.nodes.map((n: Row) => n.id), ["graph-sample-alert"], "a sample alert never links to live alerts");
});

const SHA = "a1".repeat(32), MD5 = "b2".repeat(16);
test("only usable addresses and file hashes in recognised fields can link alerts", () => {
  for (const ip of ["127.0.0.1", "::1", "0.0.0.0", "169.254.10.1", "fe80::1", "224.0.0.1", "ff02::1", "255.255.255.255", "-", "", "unknown", "not-an-ip"])
    assert.equal(sourceAddress(ip), "", ip);
  assert.equal(sourceAddress(null), "");
  assert.deepEqual(["203.0.113.9", " ::ffff:203.0.113.9 ", "2001:DB8:0:0::1", "10.0.0.5"].map(sourceAddress),
    ["203.0.113.9", "203.0.113.9", "2001:db8::1", "10.0.0.5"]);
  const sysmon = `MD5=${MD5.toUpperCase()},SHA256=${SHA.toUpperCase()},IMPHASH=${"c3".repeat(16)}`;
  assert.deepEqual(fileHashes({ winlog: { event_data: { Hashes: sysmon } } }), [SHA, MD5], "import hashes are left out");
  assert.deepEqual(fileHashes({ file: { hash: { sha256: SHA } }, "process.hash.sha256": SHA, fileinfo: { md5: MD5 } }), [SHA, MD5]);
  assert.deepEqual(fileHashes({ message: SHA, "file.hash.sha256": SHA.slice(1), "file.hash.md5": "0".repeat(32),
    "fileinfo.sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" }), [], "free text, wrong lengths and empty files");
  const none = { host: "unknown", user: "-" };
  assert.deepEqual(reasons({ ...none, src_ip: "::ffff:203.0.113.9", hashes: [SHA, MD5] }, { ...none, src_ip: "203.0.113.9", hashes: [MD5] }),
    [{ type: "source_ip", value: "203.0.113.9" }, { type: "file_hash", value: MD5 }]);
  assert.deepEqual(reasons({ ...none, src_ip: "127.0.0.1", hashes: [] }, { ...none, src_ip: "127.0.0.1", hashes: [] }), []);
});

test("the graph API links by source address and file hash, after host and account links", async () => {
  const call = async (owner: string, url: string, data?: object) => {
    const r = await (data ? POST : GET)(new Request("https://example.test/api/" + url, { method: data ? "POST" : "GET",
      headers: { "oai-authenticated-user-id": owner, "content-type": "application/json" }, body: data ? JSON.stringify(data) : undefined }));
    return { status: r.status, body: await r.json() as Row };
  };
  const alert = (key: string, hours: number, extra: object = {}) => ({ source: "windows", action: "process", process: "cmd.exe",
    command: "mimikatz sekurlsa::x", timestamp: t(hours), host: "host-" + key, user: "user-" + key, idempotency_key: key, ...extra });
  const graphFor = async (owner: string, host: string) => {
    const found = ((await call(owner, "alerts?scope=live&limit=50")).body.alerts as Row[]).find(a => a.host === host)!;
    const graph = (await call(owner, "graph/" + found.id)).body, name = new Map((graph.nodes as Row[]).map(n => [n.id, n.host]));
    const links = (graph.edges as Row[]).map(e => [[name.get(e.from), name.get(e.to)].sort().join(" "), ...e.reasons.map((r: Row) => r.type + "=" + r.value)]);
    return { graph, links: links.sort((a, b) => a[0] < b[0] ? -1 : 1), hosts: [...name.values()].sort() };
  };
  await call("graph-ip", "ingest", { events: [
    alert("root", 0, { src_ip: "203.0.113.9", file: { hash: { sha256: SHA } } }),
    alert("ip", 1, { src_ip: "::ffff:203.0.113.9" }),
    alert("hash", 2, { winlog: { event_data: { Hashes: "SHA256=" + SHA.toUpperCase() } } }),
    alert("text", 3, { message: "note " + SHA }),
    alert("late", 90, { src_ip: "203.0.113.9" }),
    alert("other", 4, { src_ip: "203.0.113.90" })] });
  await call("graph-ip-other", "ingest", { events: [alert("foreign", 1, { src_ip: "203.0.113.9" })] });
  const { graph, links, hosts } = await graphFor("graph-ip", "host-root");
  assert.deepEqual(hosts, ["host-hash", "host-ip", "host-root"]);
  assert.deepEqual(links, [["host-hash host-root", "file_hash=" + SHA], ["host-ip host-root", "source_ip=203.0.113.9"]]);
  for (const n of graph.nodes) assert.ok(!("src_ip" in n) && !("hashes" in n) && !("raw" in n), "link keys stay on the server");
  // Loopback addresses appear on many hosts and never connect them.
  await call("graph-loop", "ingest", { events: [alert("one", 0, { src_ip: "127.0.0.1" }), alert("two", 1, { src_ip: "127.0.0.1" })] });
  assert.deepEqual((await graphFor("graph-loop", "host-one")).hosts, ["host-one"]);
  // Twelve nearer alerts from one gateway must not displace the later alert for the same account.
  await call("graph-busy", "ingest", { events: [alert("busy", 0, { src_ip: "198.51.100.1" }),
    ...Array.from({ length: 12 }, (_, i) => alert("gateway" + i, 0.1 + i / 100, { src_ip: "198.51.100.1" })),
    alert("same", 40, { user: "user-busy" })] });
  const busy = await graphFor("graph-busy", "host-busy");
  const direct = (busy.graph.edges as Row[]).filter(e => e.reasons.some((r: Row) => r.type === "account"));
  assert.equal(direct.length, 1, "the account link is kept");
});

test("graph lines curve around alerts they do not connect", () => {
  // Measured from the drawn path itself, so the test does not trust the helper's own arithmetic.
  const nearest = (path: string, p: Point) => {
    const v = path.match(/-?[\d.]+/g)!.map(Number);
    const [a, c, b] = path.includes("Q") ? [v.slice(0, 2), v.slice(2, 4), v.slice(4)] : [v.slice(0, 2), [(v[0] + v[2]) / 2, (v[1] + v[3]) / 2], v.slice(2)];
    return Math.min(...Array.from({ length: 201 }, (_, i) => i / 200).map(k => Math.hypot(...[0, 1].map(d =>
      (1 - k) ** 2 * a[d] + 2 * k * (1 - k) * c[d] + k * k * b[d] - [p.x, p.y][d]) as [number, number])));
  };
  const centre = { x: 50, y: 50 };
  assert.equal(edgePath(centre, { x: 50, y: 24 }, [{ x: 73, y: 37 }]), "M50 50L50 24", "a clear line stays straight");
  // The demo's own case: alert 1 above, alert 4 below and alert 7 beyond it.
  const four = { x: 50, y: 76 }, around = edgePath({ x: 50, y: 24 }, { x: 50, y: 92 }, [centre, four]);
  assert.ok(nearest(around, centre) >= 5 && nearest(around, four) >= 5, around);
  for (let size = 2; size <= 10; size++) {
    const ring = Array.from({ length: size }, (_, i) => ({ x: 50 + 26 * Math.cos(i / size * Math.PI * 2), y: 50 + 26 * Math.sin(i / size * Math.PI * 2) }));
    for (const a of ring) for (const b of ring) if (a !== b) {
      const path = edgePath(a, b, [centre, ...ring.filter(p => p !== a && p !== b)]);
      assert.ok(nearest(path, centre) >= 5, size + " " + path);
    }
  }
});
