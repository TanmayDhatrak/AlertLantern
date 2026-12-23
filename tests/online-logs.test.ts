import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze, normalize, type Context } from '../lib/engine';
import { remember } from '../lib/history';
import { parentDomain } from '../lib/online-logs';
import * as online from '../lib/online-signals';
import { M365, MAIL } from '../lib/services';
import type { SecurityEvent } from '../lib/types';
import { GET, POST } from '../app/api/[...path]/route';
import type { Row } from './api-types';

const MINUTE = 60_000, base = Date.UTC(2026, 9, 6, 9), time = (minutes: number) => new Date(base + minutes * MINUTE).toISOString();
/** Feeds records through the engine in order, with the same history that intake keeps. */
function run(records: Record<string, unknown>[]) {
  const recent: SecurityEvent[] = [], context: Context = {};
  return records.map(raw => {
    const event = normalize(raw), finding = analyze(event, recent, [], [], [], undefined, undefined, [], context);
    recent.push(event);
    remember(context, event, finding);
    return { event, ...finding, titles: finding.evidence.map(e => e.title) };
  });
}
const signIn = (minutes: number, extra: Record<string, unknown> = {}, code = 0, country = 'DE') => ({ createdDateTime: time(minutes), timestamp: time(minutes), userPrincipalName: 'Hana@Example.com', ipAddress: '198.51.100.4',
  appDisplayName: 'Outlook', status: { errorCode: code }, location: { countryOrRegion: country }, ...extra });

test('Microsoft 365 sign-ins are read from plain and wrapped records', () => {
  const plain = normalize(signIn(0)), wrapped = normalize({ time: time(0), category: 'SignInLogs', properties: signIn(0, { ipAddress: '[2001:db8::1]:443' }, 50126) });
  assert.deepEqual([plain.source, plain.host, plain.action, plain.outcome, plain.user, plain.src_ip, plain.country], ['m365', M365, 'authentication', 'success', 'hana@example.com', '198.51.100.4', 'DE']);
  assert.deepEqual([wrapped.action, wrapped.outcome, wrapped.src_ip], ['authentication', 'failure', '2001:db8::1']);
  // Being asked for another step is not a wrong password.
  for (const code of [50074, 50076, 50140]) assert.equal(normalize(signIn(0, {}, code)).outcome, 'interrupted');
  const five = run([0, 1, 2, 3, 4, 5].map(m => signIn(m, {}, 50076)));
  assert.equal(five.at(-1)!.risk, 0);
});

test('Microsoft 365 audit records keep their settings, and ordinary records stay quiet', () => {
  const audit = (Operation: string, Parameters: [string, string][] = [], extra = {}) => ({ CreationTime: time(0), Workload: 'Exchange', Operation, UserId: 'hana@example.com', ClientIP: '198.51.100.4:5012', ResultStatus: 'True',
    Parameters: Parameters.map(([Name, Value]) => ({ Name, Value })), ...extra });
  const rule = run([audit('New-InboxRule', [['ForwardTo', 'x@example.org'], ['Name', '.']])])[0];
  assert.deepEqual([rule.event.source, rule.event.action, rule.event.outcome, rule.event.src_ip], ['m365', 'cloud', 'success', '198.51.100.4']);
  assert.match(rule.event.message, /^New-InboxRule: ForwardTo=x@example\.org; Name=\.$/);
  assert.equal(rule.title, 'Mailbox rule forwards, hides or deletes mail');
  // A normal sorting rule, a failed attempt and an ordinary role change raise nothing.
  for (const quiet of [audit('New-InboxRule', [['MoveToFolder', 'Projects'], ['Name', 'Projects']]), audit('New-InboxRule', [['ForwardTo', 'x@example.org']], { ResultStatus: 'False' }), audit('MailItemsAccessed'),
    audit('Add member to role.', [['Role.DisplayName', 'Reports Reader']])]) assert.equal(run([quiet])[0].risk, 0, String(quiet.Operation));
  assert.equal(run([audit('Add member to role.', [], { ModifiedProperties: [{ Name: 'Role.DisplayName', NewValue: '"Global Administrator"' }] })])[0].title, 'Administrator role given to a Microsoft 365 account');
});

test('an approved sign-in after refused prompts is an alert, one refused prompt is not', () => {
  const pushed = run([signIn(0, {}, 500121), signIn(1, {}, 500121), signIn(2, {}, 500121), signIn(3)]);
  assert.equal(pushed[3].title, online.MFA_SIGNAL);
  assert.ok(pushed[3].risk >= 75 && pushed[3].techniques.includes('T1621'));
  assert.equal(run([signIn(0, {}, 500121), signIn(1)])[1].risk, 0);
  assert.equal(run([signIn(0, {}, 500121), signIn(1, {}, 500121), signIn(2, {}, 500121), signIn(3, { userPrincipalName: 'other@example.com' })])[3].titles.includes(online.MFA_SIGNAL), false, 'another person');
  const again = run([signIn(0, {}, 500121), signIn(1, {}, 500121), signIn(2, {}, 500121), signIn(3), signIn(4)]);
  assert.deepEqual(again.map(r => r.titles.includes(online.MFA_SIGNAL)), [false, false, false, true, false], 'reported once');
  assert.equal(run([signIn(0, {}, 500121), signIn(1, {}, 500121), signIn(2, {}, 500121), signIn(30)])[3].risk, 0, 'too late');
});

test('two countries close together raise an alert, a known second country does not', () => {
  const fast = run([signIn(0), signIn(40, { ipAddress: '203.0.113.9' }, 0, 'NZ')])[1];
  assert.equal(fast.title, online.TRAVEL_SIGNAL);
  assert.match(fast.evidence[0].detail, /from DE and 40 minutes later from NZ/);
  // Someone who uses both, for example through a VPN, is known in both.
  assert.equal(run([signIn(0, {}, 0, 'NZ'), signIn(600), signIn(630, {}, 0, 'NZ')])[2].risk, 0);
  assert.equal(run([signIn(0), signIn(600, {}, 0, 'NZ')])[1].risk, 0, 'ten hours are enough to travel');
  const settled = run([...Array.from({ length: 10 }, (_, i) => signIn(i * 1440)), signIn(9 * 1440 + 900, {}, 0, 'FR')]).at(-1)!;
  assert.deepEqual([settled.title, settled.risk], [online.COUNTRY_SIGNAL, 45]);
  assert.equal(run([signIn(0, { location: {} }), signIn(5, {}, 0, 'NZ')])[1].risk, 0, 'an unknown country says nothing');
});

const mail = (extra: Record<string, unknown> = {}) => ({ timestamp: time(0), source: 'email', sender: 'Billing <billing@supplier.example>', recipient: 'Maya@northwind.example', subject: 'Invoice', action: 'delivered', ...extra });
test('email records are read from gateway and ECS layouts', () => {
  const e = normalize(mail({ attachments: [{ name: 'invoice.pdf' }], sender_ip: '203.0.113.5' }));
  assert.deepEqual([e.source, e.action, e.outcome, e.host, e.user, e.domain, e.src_ip], ['email', 'email', 'delivered', MAIL, 'maya@northwind.example', 'supplier.example', '203.0.113.5']);
  const ecs = normalize({ '@timestamp': time(0), email: { from: { address: ['a@one.example'] }, to: { address: ['b@two.example'] }, subject: 'x' }, event: { category: 'email', outcome: 'success' } });
  assert.deepEqual([ecs.action, ecs.user, ecs.domain], ['email', 'b@two.example', 'one.example']);
  assert.equal(run([mail()])[0].risk, 0, 'an ordinary email');
  assert.notEqual(normalize({ message: 'mail server restarted', host: 'MX-1' }).action, 'email');
});

test('risky attachments, imitated domains and forged senders are explained', () => {
  const top = (extra: Record<string, unknown>) => run([mail(extra)])[0];
  assert.equal(top({ attachments: ['photo.jpg', 'invoice.pdf.exe'] }).title, online.PROGRAM_SIGNAL);
  const macro = top({ attachments: 'plan.xlsm;readme.txt' });
  assert.deepEqual([macro.title, macro.risk < 55], [online.MACRO_SIGNAL, true]);
  for (const sender of ['a@northwlnd.example', 'a@north-wind.example', 'a@nortwhind.example', 'a@northwinds.example', 'a@n0rthwind.example']) assert.equal(top({ sender }).title, online.LOOKALIKE_SIGNAL, sender);
  for (const sender of ['a@northwind.example', 'a@mail.northwind.example', 'a@southwind.example', 'a@northwind-travel.example']) assert.equal(top({ sender }).risk, 0, sender);
  // Two private mail services with similar names are not an imitation.
  assert.equal(top({ sender: 'a@ymail.com', recipient: 'y@gmail.com' }).risk, 0);
  assert.equal(top({ sender: 'boss@northwind.example', AuthenticationDetails: 'spf=fail; dkim=none; dmarc=fail' }).title, online.SPOOF_SIGNAL);
  assert.equal(top({ sender: 'boss@northwind.example', dmarc: 'pass' }).risk, 0);
  assert.equal(top({ reply_to: 'x@gmail.com' }).title, online.REPLY_SIGNAL);
  const stopped = top({ attachments: ['a.exe'], action: 'Blocked' });
  assert.deepEqual([stopped.event.outcome, stopped.risk], ['blocked', 35]);
  assert.match(stopped.evidence[0].detail, /gateway stopped/);
});

const lookup = (seconds: number, query: string, extra: Record<string, unknown> = {}) => ({ timestamp: new Date(base + seconds * 1000).toISOString(), _path: 'dns', 'id.orig_h': '192.0.2.7', query, rcode_name: 'NOERROR', ...extra });
const long = (i: number) => 'a1b2c3d4e5f6a7b8c9d0e1f2' + String(i).padStart(4, '0');
test('DNS records are read from Zeek, Suricata, Sysmon and ECS', () => {
  const list = [lookup(0, 'Files.Example.net.'), { event_type: 'dns', dns: { rrname: 'files.example.net', rrtype: 'A' }, src_ip: '192.0.2.7' },
    { EventID: 22, Computer: 'PC-7', QueryName: 'files.example.net', QueryStatus: '0', Image: 'C:\\a.exe', User: 'CORP\\sam' }, { dns: { question: { name: 'files.example.net' }, response_code: 'NOERROR' }, host: { name: 'PC-7' } }].map(r => normalize(r));
  for (const e of list) assert.deepEqual([e.action, e.domain], ['dns', 'files.example.net'], e.source);
  assert.deepEqual([list[2].host, list[2].source, list[2].parent], ['PC-7', 'windows', '']);
  assert.equal(normalize(lookup(0, 'gone.example.net', { rcode_name: 'NXDOMAIN' })).outcome, 'nxdomain');
  assert.equal(normalize({ EventID: 22, Computer: 'PC-7', QueryName: 'gone.example.net', QueryStatus: '9003' }).outcome, 'nxdomain');
});

test('data hidden in DNS names is reported once per burst', () => {
  const burst = run(Array.from({ length: 30 }, (_, i) => lookup(i, long(i) + '.t.example.net')));
  assert.deepEqual(burst.flatMap((r, i) => r.titles.includes(online.TUNNEL_SIGNAL) ? [i] : []), [19]);
  assert.ok(burst[19].risk >= 75 && burst[19].techniques.includes('T1071.004'));
  // The same names again, short names, or many computers do not add up.
  assert.ok(run(Array.from({ length: 30 }, (_, i) => lookup(i, long(i % 5) + '.t.example.net'))).every(r => r.risk === 0));
  assert.ok(run(Array.from({ length: 30 }, (_, i) => lookup(i, `img${i}.example.net`))).every(r => r.risk === 0));
  assert.ok(run(Array.from({ length: 30 }, (_, i) => lookup(i, long(i) + '.t.example.net', { 'id.orig_h': '192.0.2.' + (i + 1) }))).every(r => r.risk === 0));
  assert.ok(run(Array.from({ length: 30 }, (_, i) => lookup(i * 60, long(i) + '.t.example.net'))).every(r => r.risk === 0), 'spread over half an hour');
});

test('many missing domains are reported once, reverse lookups never', () => {
  const missing = (i: number, name: string) => lookup(i, name, { rcode_name: 'NXDOMAIN' });
  const burst = run(Array.from({ length: 40 }, (_, i) => missing(i, `qx${i}vbn.example`)));
  assert.deepEqual(burst.flatMap((r, i) => r.titles.includes(online.GENERATED_SIGNAL) ? [i] : []), [24]);
  assert.ok(run(Array.from({ length: 40 }, (_, i) => missing(i, `h${i}.corp.example`))).every(r => r.risk === 0), 'one domain with many names');
  assert.ok(run(Array.from({ length: 40 }, (_, i) => missing(i, `${i}.2.0.192.in-addr.arpa`))).every(r => r.risk === 0));
  assert.equal(parentDomain('a.b.example.co.uk'), 'example.co.uk');
});

test('intake keeps the history between batches, and services never count as computers', async () => {
  const call = async (path: string, body?: unknown) => {
    const response = await (body ? POST : GET)(new Request('https://example.test/api/' + path, { method: body ? 'POST' : 'GET', headers: { 'oai-authenticated-user-id': 'online-owner', 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) }));
    return { status: response.status, body: await response.json() as Row };
  };
  const ago = (minutes: number) => new Date(Date.now() - minutes * MINUTE).toISOString(), cloud = (minutes: number, extra: Record<string, unknown> = {}, code = 0, country = 'DE') => signIn(0, { timestamp: ago(minutes), ...extra }, code, country);
  await call('ingest', { events: [cloud(9, {}, 500121), cloud(8, {}, 500121)] });
  await call('ingest', { events: [cloud(7, {}, 500121)] });
  assert.equal((await call('ingest', { events: [cloud(6)] })).body.alerts, 1);
  assert.equal((await call('ingest', { events: [cloud(3, { ipAddress: '203.0.113.9' }, 0, 'NZ')] })).body.alerts, 1);
  const names = Array.from({ length: 30 }, (_, i) => lookup(0, long(i) + '.t.example.net', { timestamp: new Date(Date.now() - 300_000 + i * 1000).toISOString() }));
  assert.equal((await call('ingest', { events: names.slice(0, 10) })).body.alerts, 0);
  assert.equal((await call('ingest', { events: names.slice(10) })).body.alerts, 1);
  const { alerts } = (await call('alerts')).body;
  assert.deepEqual(alerts.map((a: Row) => a.title).sort(), [online.MFA_SIGNAL, online.TRAVEL_SIGNAL, online.TUNNEL_SIGNAL].sort());
  // Only a computer counts as a host. Another person's cloud activity is not on the timeline of this alert.
  await call('ingest', { events: [cloud(5, { userPrincipalName: 'other@example.com' })] });
  assert.equal((await call('overview')).body.totals.hosts, 0);
  const far = (await call('events?country=nz')).body;
  assert.deepEqual([far.total, far.events[0].country], [1, 'NZ']);
  assert.equal((await call('events?domain=not-there.example')).body.total, 0);
  const review = (await call('investigate', { alert_id: alerts.find((a: Row) => a.title === online.MFA_SIGNAL).id })).body;
  assert.ok(review.timeline.length >= 4 && review.timeline.every((e: Row) => e.user === 'hana@example.com'));
  assert.ok(review.recommendations.some((r: string) => r.startsWith('Ask the account holder about this sign-in')));
});
