import type { SecurityEvent } from '../types';
import type { Context } from '../engine';
import { WINDOW_MS } from '../context-signals';
import { identity } from '../identity';
import { computer } from '../services';
import { accountName } from '../entities';
import { SIGNIN_DAYS, type Lookup, type SignIn } from '../online-signals';
import { BUILDUP_DAYS, BUILDUP_SIGNAL, WARNING, warningTitles } from '../buildup';
import { rows, type Row } from './core';
import { activeRules } from './rules';

const DAY = 86_400_000, CHUNK = 40;
const unique = (values: string[]) => [...new Set(values.filter(Boolean))];
/** One query per 40 values, because the database takes at most 100 values at a time. */
async function eachChunk(values: string[], ask: (marks: string, chunk: string[]) => Promise<Row[]>): Promise<Row[]> {
  const out = new Map<string, Row>();
  for (let start = 0; start < values.length; start += CHUNK) {
    const chunk = values.slice(start, start + CHUNK);
    for (const r of await ask(chunk.map(() => '?').join(','), chunk)) out.set(r.id, r);
  }
  return [...out.values()];
}
const titlesOf = (evidence: string) => { try { const list: unknown = JSON.parse(evidence); return Array.isArray(list) ? warningTitles(list) : []; } catch { return []; } };

/** Stored history for the sign-in, DNS and slow buildup checks, and the workspace's own rules. Events must be sorted by time. */
export async function intakeContext(owner: string, sample: boolean, events: SecurityEvent[]): Promise<Required<Context>> {
  const scope = sample ? 1 : 0, first = Date.parse(events[0].timestamp), to = events[events.length - 1].timestamp, from = (ms: number) => new Date(first - ms).toISOString();
  const travellers = unique(events.filter(e => e.country && e.action === 'authentication' && e.outcome === 'success').map(e => identity(e.user).toLowerCase()));
  const signIns = await eachChunk(travellers, (marks, chunk) => rows(`SELECT id,timestamp,user,country,src_ip,sample FROM events WHERE owner=? AND sample=? AND timestamp>=? AND timestamp<=? AND action='authentication' AND outcome='success' AND country<>'' AND lower(user) IN (${marks}) ORDER BY timestamp DESC LIMIT 1000`, owner, scope, from(SIGNIN_DAYS * DAY), to, ...chunk));

  const queries = events.filter(e => e.action === 'dns'), lookups: Row[] = [];
  for (const [field, values] of [['host', unique(queries.map(e => computer(e.host).toLowerCase()))], ['src_ip', unique(queries.filter(e => !computer(e.host)).map(e => identity(e.src_ip).toLowerCase()))]] as const)
    lookups.push(...await eachChunk(values, (marks, chunk) => rows(`SELECT id,timestamp,host,src_ip,domain,outcome,sample FROM events WHERE owner=? AND sample=? AND timestamp>=? AND timestamp<=? AND action='dns' AND lower(${field}) IN (${marks}) ORDER BY timestamp DESC LIMIT 2000`, owner, scope, from(WINDOW_MS), to, ...chunk)));

  const warnings = new Map<string, Row>();
  for (const [field, values] of [['host', unique(events.map(e => computer(e.host).toLowerCase()))], ['user', unique(events.map(e => accountName(e.user)))]] as const)
    // An earlier buildup alert is needed too, so that the same period is reported once.
    for (const r of await eachChunk(values, (marks, chunk) => rows(`SELECT id,timestamp,host,user,evidence,sample FROM events WHERE owner=? AND sample=? AND timestamp>=? AND timestamp<=? AND risk>=${WARNING} AND (risk<55 OR instr(evidence,?)>0) AND lower(${field}) IN (${marks}) ORDER BY timestamp DESC LIMIT 1000`, owner, scope, from(BUILDUP_DAYS * DAY), to, BUILDUP_SIGNAL, ...chunk))) warnings.set(r.id, r);

  return { custom: sample ? [] : await activeRules(owner),
    signIns: signIns.map(r => ({ ...r, sample: !!r.sample }) as unknown as SignIn), lookups: lookups.map(r => ({ ...r, sample: !!r.sample }) as unknown as Lookup),
    warnings: [...warnings.values()].map(r => ({ timestamp: r.timestamp, host: r.host, user: r.user, titles: titlesOf(r.evidence), sample: !!r.sample })) };
}
