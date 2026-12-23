import type { SecurityEvent } from '../types';
import { hostKey } from '../host-volume';
import { canLower, LEARN_DAYS, LEARN_MIN, LEARN_STEP, pattern, similar, type Decision } from '../feedback';
import { row, rows, type Row } from './core';
import { joins } from './queries';

const ROWS = 1000;
const cols = 'a.title,a.status,a.risk,a.evidence,e.timestamp,e.host,e.user,e.src_ip,e.process,e.command,e.sample';
const asDecision = (r: Row): Decision & { sample: boolean; risk: number } => {
  let evidence: Decision['evidence'] = [];
  try { const parsed: unknown = JSON.parse(r.evidence); if (Array.isArray(parsed)) evidence = parsed; } catch { /* An unreadable record teaches nothing. */ }
  return { title: r.title, status: r.status, evidence, timestamp: r.timestamp, host: r.host, user: r.user, src_ip: r.src_ip,
    process: r.process, command: r.command, sample: !!r.sample, risk: r.risk };
};

/** Reviewed alerts on the given computers, same owner and scope. */
export async function decisionsFor(owner: string, sample: boolean, events: Pick<SecurityEvent, 'host' | 'timestamp'>[]): Promise<Decision[]> {
  const hosts = [...new Set(events.map(e => hostKey(e.host)).filter(Boolean))], out: Decision[] = [];
  if (!hosts.length) return out;
  const from = new Date(Math.min(...events.map(e => Date.parse(e.timestamp))) - LEARN_DAYS * 86_400_000).toISOString();
  for (let start = 0; start < hosts.length; start += 40) {
    const chunk = hosts.slice(start, start + 40);
    const found = await rows('SELECT ' + cols + ' FROM ' + joins + " WHERE a.owner=? AND e.sample=? AND a.status<>'open' AND e.timestamp>=? AND lower(e.host) IN (" +
      chunk.map(() => '?').join(',') + ') ORDER BY e.timestamp DESC LIMIT ' + ROWS, owner, sample ? 1 : 0, from, ...chunk);
    // A cut-off list could hide a confirmed alert, so it teaches nothing.
    if (found.length < ROWS) out.push(...found.map(asDecision));
  }
  return out;
}

/** How often the pattern of one alert was rejected or confirmed, for the message after a decision. */
export async function standing(owner: string, a: Row) {
  const known = await decisionsFor(owner, !!a.sample, [{ host: a.host, timestamp: a.event_timestamp }]);
  const event = await row('SELECT process,command FROM events WHERE owner=? AND id=?', owner, a.event_id);
  const { rejected, confirmed } = similar({ title: a.title, host: a.host, user: a.user, src_ip: a.src_ip, process: event?.process ?? '', command: event?.command ?? '' }, known);
  return { rejected: rejected.length, confirmed: confirmed.length, needed: LEARN_MIN, eligible: canLower(a.risk, a.evidence) };
}

/** What the workspace has learned so far, so that a person can check it and undo it. */
export async function learned(owner: string) {
  const from = new Date(Date.now() - LEARN_DAYS * 86_400_000).toISOString();
  const all = (await rows('SELECT ' + cols + ' FROM ' + joins + " WHERE a.owner=? AND a.status<>'open' AND e.timestamp>=? ORDER BY e.timestamp DESC LIMIT " + ROWS, owner, from)).map(asDecision);
  const seen = new Set<string>(), patterns = [];
  for (const d of all) {
    const key = pattern(d) && pattern(d) + d.sample;
    if (d.status !== 'false_positive' || !key || seen.has(key)) continue;
    seen.add(key);
    const { rejected, confirmed } = similar(d, all.filter(o => o.sample === d.sample)), eligible = canLower(d.risk, d.evidence);
    patterns.push({ title: d.title, host: d.host, user: d.user, command: d.command.slice(0, 200), sample: d.sample, latest: d.timestamp,
      rejected: rejected.length, confirmed: confirmed.length, eligible, active: eligible && rejected.length >= LEARN_MIN && !confirmed.length });
  }
  patterns.sort((a, b) => Number(b.active) - Number(a.active) || b.rejected - a.rejected || b.latest.localeCompare(a.latest));
  return { patterns: patterns.slice(0, 50), needed: LEARN_MIN, days: LEARN_DAYS, step: LEARN_STEP };
}
