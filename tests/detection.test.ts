import test from "node:test";
import assert from "node:assert/strict";
import { analyze, matchesRule, normalize } from "../lib/engine";
import { rules } from "../lib/rules";
import { sampleEvents } from "../lib/samples";
import type { SecurityEvent } from "../lib/types";

const clock = Date.parse("2026-10-01T12:00:00Z");
const stamp = (second: number) => new Date(clock + second * 1000).toISOString();
function login(second: number, extra: Record<string, unknown> = {}, sample = false) {
  return normalize({
    timestamp: stamp(second), source: "windows", host: "lab", user: "analyst",
    action: "authentication", outcome: "failure", message: "Account logon", ...extra,
  }, sample);
}
function context(event: SecurityEvent, history: SecurityEvent[]) {
  return analyze(event, history).evidence.filter(row => ["correlation", "anomaly"].includes(row.engine));
}
const failures = Array.from({ length: 5 }, (_, index) => login(index));
const success = login(6, { outcome: "success" });

test("all 24 curated rule IDs are unique and each rule has a matching event", () => {
  const samples = sampleEvents(clock);
  const fixtures = [
    ...samples,
    { source: "windows", process: "psexec.exe", command: "psexec.exe" },
    { source: "linux", process: "sh", command: "fixture >> authorized_keys" },
    { event_type: "alert", alert: { category: "Web Application Attack", signature: "Injection attempt" } },
    { winlog: { event_id: 4732, event_data: { TargetSid: "S-1-5-32-544" } } },
    { EventID: 7045, ImagePath: "C:\\Users\\Public\\example.exe" },
    { EventID: 5001, ProviderName: "Microsoft-Windows-Windows Defender" },
    { winlog: { event_id: 21, provider_name: "Microsoft-Windows-Sysmon" } },
    { eventSource: "iam.amazonaws.com", eventName: "DeactivateMFADevice" },
    { eventSource: "iam.amazonaws.com", eventName: "AttachRolePolicy", requestParameters: { policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" } },
    { eventSource: "iam.amazonaws.com", eventName: "CreateAccessKey", userIdentity: { type: "Root" } },
    { source: "linux", process: "/usr/bin/systemctl", command: "systemctl stop auditd" },
    { source: "linux", process: "systemctl", command: "systemctl enable /tmp/test.service" },
    ...([["New-InboxRule", "ForwardTo", "x@example.org"], ["Set-Mailbox", "ForwardingSmtpAddress", "smtp:x@example.org"], ["Consent to application.", "ConsentType", "User"],
      ["Add member to role.", "Role.DisplayName", "Global Administrator"], ["Set-AdminAuditLogConfig", "UnifiedAuditLogIngestionEnabled", "False"]]
      .map(([Operation, Name, Value]) => ({ Workload: "Exchange", Operation, UserId: "a@example.com", Parameters: [{ Name, Value }] }))),
  ].map(row => normalize(row));
  assert.equal(new Set(rules.map(r => r.id)).size, rules.length);
  assert.equal(rules.length, 24);
  for (const rule of rules) assert.ok(fixtures.some(event => matchesRule(event, rule)), rule.title);
});

test("alternative selections, exclusions and source restrictions are enforced", () => {
  const install = { "winlog.event_id": 4697, "winlog.event_data.ServiceFileName": "C:\\Temp\\service.exe" };
  assert.ok(analyze(normalize(install)).techniques.includes("T1543.003"));
  assert.deepEqual(analyze(normalize({ ...install, source: "not-windows" })).techniques, []);
  const stopped = normalize({ source: "linux", process: "/usr/sbin/service", command: "service auditd stop" });
  assert.ok(analyze(stopped).techniques.includes("T1685.004"));
  const attempt = { eventSource: "iam.amazonaws.com", eventName: "DeactivateMFADevice" };
  assert.equal(analyze(normalize(attempt)).techniques.includes("T1556.006"), true);
  assert.deepEqual(analyze(normalize({ ...attempt, errorCode: "AccessDenied", status: "success" })).techniques, []);
  assert.deepEqual(analyze(normalize({ ...attempt, outcome: "failure" })).techniques, []);
  const rejectedStop = normalize({ eventSource: "cloudtrail.amazonaws.com", eventName: "StopLogging", errorCode: "AccessDenied" });
  assert.deepEqual(analyze(rejectedStop).techniques, []);
});

test("malformed rules cannot silently match", () => {
  const event = normalize({ source: "windows", action: "process", message: "administration" });
  const rule = rules[0];
  for (const condition of ["selection or selection_alt", "selection and not filter", "all of them"]) {
    assert.throws(() => matchesRule(event, { ...rule, detection: { selection: { message: "*" }, condition } }), /condition/);
  }
  for (const key of ["message|unsupported", "message|contains|endswith"]) {
    assert.throws(() => matchesRule(event, { ...rule, detection: { selection: { [key]: "x" }, condition: "selection" } }), /modifier/);
  }
  assert.throws(() => matchesRule(event, { ...rule, detection: { selection: {}, condition: "selection" } }), /field/);
  assert.equal(matchesRule(event, { ...rule, detection: { selection: { absent: "*" }, condition: "selection" } }), false);
});

test("Winlogbeat, ECS, CloudTrail and sshd fields become normalized identities and outcomes", () => {
  const windows = normalize({ "@timestamp": stamp(0), winlog: { event_id: 4625, computer_name: "win-lab",
    event_data: { TargetUserName: "test", IpAddress: "192.0.2.5", password: "example" } }, status: "0xc000006d" });
  assert.deepEqual([windows.source, windows.host, windows.user, windows.src_ip, windows.outcome], ["windows", "win-lab", "test", "192.0.2.5", "failure"]);
  assert.equal(JSON.stringify(windows.raw).includes("example"), false);
  const ecs = normalize({ host: { name: "workbench", os: { type: "windows" } }, user: { name: "operator" },
    source: { ip: "192.0.2.10" }, process: { name: "test.exe", command_line: "test.exe" }, event: { category: ["process"] } });
  assert.deepEqual([ecs.source, ecs.host, ecs.user, ecs.src_ip, ecs.process, ecs.action], ["windows", "workbench", "operator", "192.0.2.10", "test.exe", "process"]);
  const cloud = normalize({ eventName: "ConsoleLogin", responseElements: { ConsoleLogin: "Success" },
    recipientAccountId: "lab", userIdentity: { userName: "analyst" }, sourceIPAddress: "192.0.2.8", eventTime: stamp(0) });
  assert.deepEqual([cloud.source, cloud.action, cloud.outcome, cloud.host, cloud.user, cloud.timestamp], ["cloud", "authentication", "success", "lab", "analyst", stamp(0)]);
  const ssh = normalize({ host: "linux-lab", message: "sshd[171]: Failed password for invalid user visitor from 192.0.2.12 port 3333" });
  assert.deepEqual([ssh.source, ssh.user, ssh.src_ip, ssh.outcome], ["linux", "visitor", "192.0.2.12", "failure"]);
});

test("sensor alert preserves priority without guessing a technique", () => {
  const network = normalize({ event_type: "alert", alert: { category: "Policy", signature: "Policy match" } });
  const result = analyze(network);
  assert.equal(network.source, "suricata");
  assert.equal(result.risk, 75);
  assert.deepEqual(result.techniques, []);
  const zeek = normalize({ _path: "dns", ts: clock / 1000 + 0.25, "id.orig_h": "192.0.2.4", "id.resp_h": "192.0.2.2", query: "MAIL.Example.test." });
  assert.deepEqual([zeek.source, zeek.src_ip, zeek.dst_ip, zeek.timestamp], ["zeek", "192.0.2.4", "192.0.2.2", stamp(.25)]);
  const indicator = { type: "domain", value: "example.test", note: "lab" };
  assert.equal(analyze(zeek, [], [indicator]).risk, 0);
  assert.equal(analyze(zeek, [], [{ ...indicator, value: "mail.example.test" }]).risk, 90);
});

test("unrelated sign-ins with absent hosts or account placeholders cannot form an incident", () => {
  for (const host of [undefined, "lab", "unknown", "-"]) {
    const sequence = Array.from({ length: 6 }, (_, index) => login(index, {
      user: undefined, host, src_ip: "192.0.2." + (10 + index), outcome: index === 5 ? "success" : "failure",
    }));
    assert.deepEqual(context(sequence[5], sequence.slice(0, 5)), []);
  }
  assert.deepEqual(context({ ...success, host: "unknown" }, failures.map(e => ({ ...e, host: "unknown" }))), []);
  const sameIP = failures.map(e => ({ ...e, user: "unknown", src_ip: "192.0.2.7" }));
  assert.equal(context({ ...success, user: "unknown", src_ip: "192.0.2.7" }, sameIP)[0]?.score, 90);
  const service = normalize({ EventID: 4625, Computer: "lab", SubjectUserName: "SYSTEM" });
  assert.equal(service.user, "unknown");
  assert.deepEqual(context({ ...success, user: "unknown", src_ip: "::::" }, sameIP.map(e => ({ ...e, src_ip: "::::" }))), []);
  const ipv6 = sameIP.map(e => ({ ...e, src_ip: "2001:0db8:0:0:0:0:0:2" }));
  assert.equal(context({ ...success, user: "unknown", src_ip: "2001:db8::2" }, ipv6)[0]?.score, 90);
});

test("correlation isolates sample scope, times, hosts and independent account/IP windows", () => {
  assert.deepEqual(context(success, failures.map(e => ({ ...e, sample: true }))), []);
  assert.deepEqual(context({ ...success, sample: true }, failures), []);
  assert.deepEqual(context(success, failures.map(e => ({ ...e, host: "other" }))), []);
  assert.deepEqual(context(success, failures.map(e => ({ ...e, timestamp: stamp(-595) }))), []);
  assert.deepEqual(context(success, failures.map(e => ({ ...e, timestamp: stamp(7) }))), []);
  const split = failures.map((e, index) => index < 3 ? e : { ...e, user: "other", src_ip: "192.0.2.2" });
  assert.ok(context({ ...success, src_ip: "192.0.2.2" }, split).every(e => e.score < 55));
  assert.equal(context(success, failures.map(e => ({ ...e, timestamp: stamp(-594) })))[0]?.score, 90);
});

test("distinguish password spray from repeated failures and flag only a new stable origin", () => {
  const spray = failures.map((event, index) => ({ ...event, user: "user" + index, src_ip: "192.0.2.7" }));
  assert.ok(context(spray[4], spray.slice(0, 4)).some(e => e.technique === "T1110.003"));
  assert.equal(context(failures[4], failures.slice(0, 4)).some(e => e.technique === "T1110.003"), false);
  const prior = failures.map(e => ({ ...e, outcome: "success", src_ip: "192.0.2.7" }));
  assert.equal(context({ ...success, src_ip: "192.0.2.2" }, prior)[0]?.score, 40);
  assert.deepEqual(context({ ...success, src_ip: "192.0.2.7" }, prior), []);
});

test("multi-stage evidence requires ordered failures, success and a flagged process for the same account", () => {
  const process = normalize({ timestamp: stamp(8), source: "windows", user: "analyst", host: "lab", process: "powershell.exe", command: "powershell.exe -enc [fixture]" });
  assert.ok(context(process, [...failures, success]).some(e => e.technique === "T1078"));
  assert.deepEqual(context(process, [...failures, { ...success, timestamp: stamp(-1) }]), []);
  assert.deepEqual(context({ ...process, user: "other" }, [...failures, success]), []);
  assert.deepEqual(context({ ...process, command: "powershell.exe Get-Date" }, [...failures, success]), []);
});
