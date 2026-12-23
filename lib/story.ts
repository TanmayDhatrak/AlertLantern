import type { Evidence } from './types';
import { tacticsFor } from './chains';
import { ruleRemediation } from './rules';
import { computer, isService } from './services';
import { identity, origin } from './identity';
import { parentDomain } from './online-logs';
import { accountName } from './entities';
import { startedProgram, programName } from './process-tree';

// Turns related alerts into one incident with a timeline. Every sentence comes from a fixed pattern filled with
// recorded fields, and every line points to its record. No language model takes part, so nothing can be made up.
export const STORY_DAYS = 14;
/** Alerts on one computer belong together when they are close. The same person may continue on another device later. */
export const COMPUTER_GAP_HOURS = 4;
export const PERSON_GAP_HOURS = 12;
export const MAX_SPAN_HOURS = 72;
export const MAX_ALERTS = 50;
// A shared server or a shared account touches many unrelated alerts, so it does not connect them.
const HUB = 8;
const HOUR = 3_600_000;
export const BEFORE = HOUR;
const LINES = 80;

export type StoryRow = { id: string; timestamp: string; source: string; host: string; user: string; action: string; outcome: string; src_ip: string; dst_ip: string;
  process: string; command: string; parent: string; message: string; country: string; domain: string; risk: number; techniques: string[]; evidence: Evidence[];
  alert_id: string | null; title: string | null; severity: string; status: string | null; case_id: string | null };
type Alert = StoryRow & { alert_id: string; title: string };
export type Line = { time: string; until: string | null; count: number; kind: 'alert' | 'warning' | 'sign-in'; stage: string; what: string; detail: string; findings: string[];
  severity: string; status: string | null; because: string; event_id: string; alert_id: string | null };

const STAGES: [string, string][] = [['initial-access', 'Getting in'], ['impact', 'Causing damage'], ['exfiltration', 'Sending data out'], ['credential-access', 'Getting passwords'],
  ['lateral-movement', 'Moving to other computers'], ['persistence', 'Staying in'], ['execution', 'Running programs'], ['privilege-escalation', 'Gaining rights'], ['defense-impairment', 'Switching off protection'],
  ['stealth', 'Hiding'], ['collection', 'Collecting data'], ['command-and-control', 'Remote control'], ['discovery', 'Looking around'], ['reconnaissance', 'Scouting'], ['resource-development', 'Preparing']];
/** One plain word for the purpose of a step. A technique can serve several purposes, so this is the most telling one. */
export function stageOf(techniques: string[]): string {
  const tactics = tacticsFor(techniques);
  return STAGES.find(([slug]) => tactics.has(slug))?.[1] ?? '';
}
// Log text may contain line breaks. Without them, no record can add its own line to a story.
const clean = (value: string) => value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
export const personOf = (user: string, who: Map<string, string>) => { const a = accountName(user); return a ? clean(who.get(a) ?? a) : ''; };

/** Groups alerts of one workspace and scope, oldest first. Every alert appears in exactly one group. */
export function groupAlerts(input: Alert[], who: Map<string, string>): Alert[][] {
  const alerts = [...input].sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.alert_id.localeCompare(b.alert_id));
  const machines = alerts.map(a => computer(a.host).toLowerCase()), persons = alerts.map(a => personOf(a.user, who));
  const spread = (keys: string[], others: string[]) => {
    const seen = new Map<string, Set<string>>();
    keys.forEach((k, i) => { if (k && others[i]) seen.set(k, (seen.get(k) ?? new Set()).add(others[i])); });
    return new Set([...seen].filter(([, set]) => set.size > HUB).map(([k]) => k));
  };
  const busyMachines = spread(machines, persons), busyPersons = spread(persons, machines);
  const group = alerts.map((_, i) => [i]), at = alerts.map(a => Date.parse(a.timestamp));
  for (const [keys, busy, gap] of [[machines, busyMachines, COMPUTER_GAP_HOURS], [persons, busyPersons, PERSON_GAP_HOURS]] as const) {
    const last = new Map<string, number>();
    keys.forEach((key, i) => {
      if (!key || busy.has(key)) return;
      const before = last.get(key);
      last.set(key, i);
      if (before === undefined || at[i] - at[before] > gap * HOUR || group[before] === group[i]) return;
      const joined = [...group[before], ...group[i]], times = joined.map(j => at[j]);
      if (joined.length > MAX_ALERTS || Math.max(...times) - Math.min(...times) > MAX_SPAN_HOURS * HOUR) return;
      for (const j of joined) group[j] = joined;
    });
  }
  return [...new Set(group)].map(g => g.sort((a, b) => a - b).map(i => alerts[i]));
}

export function duration(ms: number): string {
  const minutes = Math.round(ms / 60_000), plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;
  return minutes < 1 ? 'less than a minute' : minutes < 90 ? plural(minutes, 'minute') : minutes < 2880 ? plural(Math.round(minutes / 60), 'hour') : plural(Math.round(minutes / 1440), 'day');
}
const listed = (items: string[]) => items.length < 2 ? items.join('') : items.slice(0, -1).join(', ') + ' and ' + items.at(-1);
const some = (items: string[], max: number) => items.length > max ? [...items.slice(0, max), `${items.length - max} more`] : items;
const severities = ['info', 'low', 'medium', 'high', 'critical'];
const worst = (rows: { severity: string }[]) => rows.reduce((top, r) => severities.indexOf(r.severity) > severities.indexOf(top) ? r.severity : top, 'info');

/** What a record says happened, in one sentence. */
export const deed = (r: StoryRow) => clean(sentence(r));
function sentence(r: StoryRow): string {
  const who = identity(r.user), host = identity(r.host), on = computer(r.host) ? ' on ' + host : '', from = origin(r.src_ip) ? ' from ' + r.src_ip : '';
  if (r.action === 'email') return `${who || 'Someone'} ${r.outcome === 'blocked' ? 'was sent an email that the gateway stopped' : 'received an email'}${r.domain ? ' from ' + r.domain : ''}`;
  if (r.action === 'process') {
    const program = startedProgram(r) || 'A program', parent = programName(r.parent);
    return (parent ? `${parent} started ${program}` : `${program} started`) + on + (who ? ', account ' + who : '');
  }
  if (r.action === 'authentication') {
    const place = (host ? ' to ' + host : '') + from + (r.country ? ' (' + r.country + ')' : '');
    return r.outcome === 'success' ? `${who || 'Someone'} signed in${place}` : r.outcome === 'interrupted' ? `A sign-in as ${who || 'someone'}${place} needed another step` : `A sign-in as ${who || 'someone'}${place} failed`;
  }
  if (r.action === 'cloud') return `${who || 'Someone'} changed a setting in ${isService(r.host) ? host : 'the cloud account'}${from}`;
  if (r.action === 'dns') return `${computer(r.host) || r.src_ip || 'A computer'} looked up a name${r.domain ? ' under ' + parentDomain(r.domain) : ''}`;
  if (r.action === 'network') return r.outcome === 'alert' ? `The network sensor reported traffic${from}${identity(r.dst_ip) ? ' to ' + r.dst_ip : on}` : `Network traffic${from}${identity(r.dst_ip) ? ' to ' + r.dst_ip : ''}${on}`;
  return `A record${on || ' without a computer name'}${who ? ', account ' + who : ''}`;
}

export function brief(alerts: Alert[], who: Map<string, string>) {
  const people = [...new Set(alerts.map(a => personOf(a.user, who)).filter(Boolean))], computers = [...new Map(alerts.map(a => [computer(a.host).toLowerCase(), clean(a.host)])).entries()].filter(([k]) => k).map(([, v]) => v);
  const services = [...new Set(alerts.filter(a => isService(a.host)).map(a => identity(a.host)))];
  const names = [...some(people, 2), ...some(computers, 2)], first = alerts[0], last = alerts.at(-1)!;
  const stages = [...new Set(alerts.map(a => stageOf(a.techniques)).filter(Boolean))];
  const top = alerts.reduce((a, b) => b.risk > a.risk ? b : a);
  return { id: first.alert_id, title: listed(names) || listed(services) || first.title, severity: worst(alerts), started: first.timestamp, ended: last.timestamp, span: duration(Date.parse(last.timestamp) - Date.parse(first.timestamp)),
    alerts: alerts.length, open: alerts.filter(a => a.status === 'open').length, in_case: alerts.filter(a => a.case_id).length, people, computers, services, stages, top: top.title };
}

function because(row: StoryRow, group: Alert[], who: Map<string, string>): string {
  const others = group.filter(a => a.id !== row.id), machine = computer(row.host).toLowerCase(), person = personOf(row.user, who);
  const sameMachine = !!machine && others.some(a => computer(a.host).toLowerCase() === machine), samePerson = !!person && others.some(a => personOf(a.user, who) === person);
  return sameMachine && samePerson ? 'Same computer and person as other lines' : sameMachine ? 'Same computer as another line' : samePerson ? 'Same person as another line' : '';
}

/** Writes the story. `around` holds warnings and successful sign-ins of the same people and computers near the alerts. */
export function buildStory(alerts: Alert[], around: StoryRow[], who: Map<string, string>, cutOff = false) {
  const head = brief(alerts, who), start = Date.parse(head.started), known = new Set(alerts.map(a => a.id));
  const machines = new Set(alerts.map(a => computer(a.host).toLowerCase()).filter(Boolean)), persons = new Set(head.people);
  const ours = around.filter(r => !known.has(r.id) && (machines.has(computer(r.host).toLowerCase()) || persons.has(personOf(r.user, who))));
  const context: [StoryRow, Line['kind']][] = ours.filter(r => r.risk >= 30 && !r.alert_id).map(r => [r, 'warning']);
  // The last sign-in of each person before the first alert often shows where it began.
  const before = new Map<string, StoryRow>();
  for (const r of ours) if (r.action === 'authentication' && r.outcome === 'success' && r.risk < 30 && r.timestamp <= head.started && Date.parse(r.timestamp) >= start - BEFORE) {
    const key = personOf(r.user, who) || r.host, old = before.get(key);
    if (!old || r.timestamp > old.timestamp) before.set(key, r);
  }
  context.push(...[...before.values()].map((r): [StoryRow, Line['kind']] => [r, 'sign-in']));
  const rows = [...alerts.map((r): [StoryRow, Line['kind']] => [r, 'alert']), ...context].sort(([a], [b]) => a.timestamp.localeCompare(b.timestamp) || a.id.localeCompare(b.id));

  const lines: Line[] = [];
  for (const [r, kind] of rows) {
    const findings = [...new Set(r.evidence.filter(e => e.score >= 30 && e.engine !== 'feedback').sort((a, b) => b.score - a.score).map(e => e.title))].slice(0, 4);
    const line: Line = { time: r.timestamp, until: null, count: 1, kind, stage: stageOf(r.techniques), what: deed(r), detail: clean(r.command || r.message).slice(0, 300), findings: kind === 'sign-in' ? [] : findings,
      severity: kind === 'sign-in' ? 'info' : r.severity, status: r.status, because: because(r, alerts, who), event_id: r.id, alert_id: r.alert_id };
    const last = lines.at(-1);
    // Identical neighbours become one line, which links to the first of them.
    if (last && last.kind === kind && last.what === line.what && last.findings.join() === line.findings.join() && last.status === line.status) { last.count++; last.until = r.timestamp; continue; }
    lines.push(line);
  }
  const shown = lines.slice(0, LINES), firstAlert = lines.find(l => l.kind === 'alert')!;

  const tally = (pick: (r: StoryRow) => string) => {
    const out = new Map<string, { name: string; alerts: number; last: string }>();
    for (const a of alerts) { const name = clean(pick(a)), k = name.toLowerCase(); if (name) out.set(k, { name: out.get(k)?.name ?? name, alerts: (out.get(k)?.alerts ?? 0) + 1, last: a.timestamp }); }
    return [...out.values()].sort((a, b) => b.alerts - a.alerts || a.name.localeCompare(b.name));
  };
  const affected = { people: tally(r => personOf(r.user, who)), computers: tally(r => computer(r.host)), services: tally(r => isService(r.host) ? identity(r.host) : ''),
    addresses: tally(r => origin(r.src_ip)).slice(0, 10), domains: tally(r => parentDomain(r.domain ?? '')).slice(0, 10) };

  const unknown: string[] = [], entry = head.stages.includes('Getting in');
  if (!entry && ![...before.values()].length) unknown.push('How it began. No email, sign-in or other way in was recorded before the first alert.');
  if (head.open) unknown.push(`Whether ${head.open === 1 ? 'one alert is' : head.open + ' alerts are'} real. Nobody has decided on ${head.open === 1 ? 'it' : 'them'} yet.`);
  if (alerts.some(a => a.action === 'network' && a.outcome === 'alert')) unknown.push('Whether the reported network traffic succeeded. A sensor sees the attempt, not the result.');
  if (alerts.some(a => a.action === 'email' && a.outcome !== 'blocked')) unknown.push('Whether anyone opened the email. The mail log records only the delivery.');
  unknown.push('Whether all lines have one cause. They share a person or computer and are close in time, which does not prove it.');
  if (cutOff || lines.length > LINES) unknown.push('What else happened. The incident has more records than this page shows.');

  const count = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const places = [affected.computers.length && count(affected.computers.length, 'computer'), affected.people.length && count(affected.people.length, 'person', 'people'), ...affected.services.map(s => s.name)].filter((p): p is string => !!p);
  const summary = [`The first alert is “${firstAlert.findings[0] ?? alerts[0].title}”: ${firstAlert.what}.`,
    alerts.length > 1 ? `${count(alerts.length - 1, 'more alert')} followed within ${head.span}${places.length ? ', involving ' + listed(places) : ''}.` : 'No other alert is linked to it.',
    head.top !== alerts[0].title ? `The most serious finding is “${head.top}”.` : '', head.stages.length > 1 ? `Steps seen: ${listed(head.stages.map(s => s.toLowerCase()))}.` : ''].filter(Boolean).join(' ');
  const checks = ruleRemediation([...new Set(alerts.flatMap(a => a.techniques))]).slice(0, 5);
  const text = [summary, '', 'Timeline (UTC)', ...shown.map(l => `- ${l.time.slice(0, 16).replace('T', ' ')} ${l.what}${l.count > 1 ? `, ${l.count} times` : ''}${l.findings.length ? '. ' + l.findings.join('; ') : ''}`),
    '', 'Not known', ...unknown.map(u => '- ' + u)].join('\n').slice(0, 7900);
  return { ...head, summary, lines: shown, affected, unknown, checks, text, alert_ids: alerts.map(a => a.alert_id), free_ids: alerts.filter(a => !a.case_id).map(a => a.alert_id), cases: [...new Set(alerts.flatMap(a => a.case_id ? [a.case_id] : []))] };
}

/** Alerts outside the incident that share an outside address with it. A hint only: many people can use one address. */
export function possiblyRelated(group: Alert[], all: Alert[]) {
  const inside = new Set(group.map(a => a.alert_id)), addresses = new Set(group.map(a => origin(a.src_ip)).filter(Boolean));
  const from = Date.parse(group[0].timestamp) - MAX_SPAN_HOURS * HOUR, to = Date.parse(group.at(-1)!.timestamp) + MAX_SPAN_HOURS * HOUR;
  return all.filter(a => !inside.has(a.alert_id) && addresses.has(origin(a.src_ip)) && Date.parse(a.timestamp) >= from && Date.parse(a.timestamp) <= to).slice(0, 10)
    .map(a => ({ alert_id: a.alert_id, title: a.title, severity: a.severity, host: a.host, timestamp: a.timestamp, address: origin(a.src_ip) }));
}
