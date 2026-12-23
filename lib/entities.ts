import type { Evidence } from './types';
import { severityFor } from './severity';
import { identity } from './identity';
import { computer } from './services';

// A risk score for each person and computer. It adds up different findings over two weeks, so many small warnings
// become visible even when none of them raised an alert. It ranks what to look at first and proves nothing.
export const RISK_DAYS = 14;
export const HALF_LIFE_DAYS = 3;
const SCALE = 150, DAY = 86_400_000;

// Built-in accounts exist on every computer. The same name does not mean the same person.
const BUILT_IN = new Set(['system', 'local service', 'network service', 'localsystem', 'anonymous logon', 'nt authority\\system', 'nt authority\\local service',
  'nt authority\\network service', 'root', 'daemon', 'nobody', 'www-data', 'dwm-1', 'umfd-0', 'umfd-1']);
/** The account in lower case, or nothing for built-in and computer accounts. */
export function accountName(value: string): string {
  const name = identity(value).toLowerCase();
  return !name || BUILT_IN.has(name) || name.endsWith('$') ? '' : name;
}
const GENERIC = new Set(['administrator', 'admin', 'guest', 'info', 'support', 'office', 'sales', 'service', 'user', 'test', 'backup', 'postmaster', 'noreply', 'no-reply']);
/** maya.hr, COMPANY\maya.hr and maya.hr@example.com share the short name maya.hr. General names such as admin have none. */
export function shortName(account: string): string {
  const name = account.replace(/^[^\\]*\\/, '').replace(/@[^@]*$/, '');
  return GENERIC.has(name) || name.length < 3 ? '' : name;
}
/**
 * Joins the spellings of one person. It only does so while a short name belongs to one mail domain and one Windows
 * domain, because sam@one.example and sam@two.example are different people.
 */
export function people(accounts: Iterable<string>): Map<string, string> {
  const all = [...new Set(accounts)].filter(Boolean), groups = new Map<string, string[]>();
  for (const a of all) { const s = shortName(a); if (s) groups.set(s, [...(groups.get(s) ?? []), a]); }
  const out = new Map(all.map(a => [a, a]));
  for (const [name, spellings] of groups) {
    const mail = spellings.filter(a => a.includes('@')), windows = spellings.filter(a => a.includes('\\'));
    if (mail.length <= 1 && windows.length <= 1) for (const a of spellings) out.set(a, name);
  }
  return out;
}

export type RiskRow = { id: string; timestamp: string; host: string; user: string; risk: number; evidence: Evidence[]; status?: string | null; alert_id?: string | null };
export type Reason = { title: string; count: number; points: number; score: number; latest: string; event_id: string; alert_id: string | null };
export type Entity = { kind: 'person' | 'computer'; name: string; also: string[]; score: number; level: string; reasons: Reason[]; warnings: number; alerts: number; latest: string; days: number };

/** Warnings that only sum up or explain other evidence would count the same fact twice. */
const DERIVED = new Set(['feedback', 'buildup']);
export function entityRisk(rows: RiskRow[], now = Date.now(), accounts = people(rows.map(r => accountName(r.user)))): Entity[] {
  type Group = Entity & { found: Map<string, Reason>; seen: Set<string>; names: Set<string> };
  const groups = new Map<string, Group>();
  for (const r of rows) {
    // Someone checked this alert and found nothing wrong.
    if (r.status === 'false_positive') continue;
    const age = Math.max(0, (now - Date.parse(r.timestamp)) / DAY);
    if (!(age <= RISK_DAYS)) continue;
    const items = r.evidence.filter(e => e.score >= 30 && !DERIVED.has(e.engine));
    if (!items.length) continue;
    const account = accountName(r.user), host = computer(r.host).toLowerCase();
    for (const [kind, key, shown] of [['person', accounts.get(account) ?? account, account], ['computer', host, identity(r.host)]] as const) {
      if (!key) continue;
      const id = kind + '|' + key;
      const g = groups.get(id) ?? { kind, name: kind === 'person' ? key : shown, also: [], score: 0, level: '', reasons: [], warnings: 0, alerts: 0, latest: '', days: 0, found: new Map(), seen: new Set(), names: new Set() };
      groups.set(id, g);
      g.names.add(shown); g.seen.add(r.timestamp.slice(0, 10));
      if (r.alert_id) g.alerts++; else g.warnings++;
      if (r.timestamp > g.latest) g.latest = r.timestamp;
      for (const e of items) {
        // Learning may have lowered the event, so its evidence cannot count for more than the event itself.
        const score = Math.min(e.score, r.risk), points = score * 0.5 ** (age / HALF_LIFE_DAYS), old = g.found.get(e.title);
        if (!old) g.found.set(e.title, { title: e.title, count: 1, points, score, latest: r.timestamp, event_id: r.id, alert_id: r.alert_id ?? null });
        else {
          old.count++;
          if (points > old.points) Object.assign(old, { points, score, event_id: r.id, alert_id: r.alert_id ?? null });
          if (r.timestamp > old.latest) old.latest = r.timestamp;
        }
      }
    }
  }
  return [...groups.values()].map(({ found, seen, names, ...g }) => {
    // Each different finding closes part of the remaining gap to 100, so repeats of one finding never add up.
    const score = Math.min(99, Math.round(100 * (1 - [...found.values()].reduce((left, r) => left * (1 - r.points / SCALE), 1))));
    return { ...g, score, level: severityFor(score), days: seen.size, also: g.kind === 'person' ? [...names].filter(n => n !== g.name).sort().slice(0, 5) : [],
      reasons: [...found.values()].sort((a, b) => b.points - a.points).map(r => ({ ...r, points: Math.round(r.points) })) };
  }).sort((a, b) => b.score - a.score || b.latest.localeCompare(a.latest) || a.name.localeCompare(b.name));
}
