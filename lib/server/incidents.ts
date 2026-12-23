import type { Evidence } from '../types';
import { accountName } from '../entities';
import { computer } from '../services';
import { BEFORE, brief, buildStory, groupAlerts, MAX_SPAN_HOURS, personOf, possiblyRelated, STORY_DAYS, type StoryRow } from '../story';
import { APIError, row, rows, type Row } from './core';
import { knownPeople } from './entities';
import { scopeSQL } from './queries';

const ALERTS = 500, AROUND = 400, HOUR = 3_600_000;
const cols = 'e.id,e.timestamp,e.source,e.host,e.user,e.action,e.outcome,e.src_ip,e.dst_ip,e.process,substr(e.command,1,600) AS command,e.parent,substr(e.message,1,600) AS message,e.country,e.domain,e.risk,e.severity,e.techniques,e.evidence,a.id AS alert_id,a.title,a.status,a.case_id,e.sample';
const list = <T>(value: string): T[] => { try { const parsed: unknown = JSON.parse(value); return Array.isArray(parsed) ? parsed : []; } catch { return []; } };
const story = (r: Row) => ({ ...r, techniques: list<string>(r.techniques), evidence: list<Evidence>(r.evidence) }) as unknown as StoryRow & { sample: number };
type AlertRow = StoryRow & { alert_id: string; title: string; sample: number };

/** Alerts that nobody dismissed, newest first in the query, so a limit drops the oldest ones. */
async function alerts(owner: string, sample: number | null, from: string, to = '9999') {
  const found = await rows('SELECT ' + cols + " FROM alerts a JOIN events e ON e.owner=a.owner AND e.id=a.event_id WHERE a.owner=? AND a.status<>'false_positive' AND e.timestamp>=? AND e.timestamp<=?" + scopeSQL(sample) +
    ' ORDER BY e.timestamp DESC,a.id LIMIT ' + (ALERTS + 1), owner, from, to);
  return { list: found.slice(0, ALERTS).map(story) as AlertRow[], cut: found.length > ALERTS };
}
/** Sample and live alerts never share an incident. */
const groups = (all: AlertRow[], who: Map<string, string>) => [0, 1].flatMap(s => groupAlerts(all.filter(a => a.sample === s), who)) as AlertRow[][];

export async function incidents(owner: string, sample: number | null) {
  const from = new Date(Date.now() - STORY_DAYS * 24 * HOUR).toISOString();
  const { list: all, cut } = await alerts(owner, sample, from), who = await knownPeople(owner, from, sample), found = groups(all, who);
  const rank = ['critical', 'high', 'medium', 'low', 'info'];
  const linked = found.filter(g => g.length > 1).map(g => ({ ...brief(g, who), sample: g[0].sample })).sort((a, b) => rank.indexOf(a.severity) - rank.indexOf(b.severity) || b.ended.localeCompare(a.ended));
  return { incidents: linked.slice(0, 100), total: linked.length, single: found.filter(g => g.length === 1).length, days: STORY_DAYS, truncated: cut };
}

export async function incident(owner: string, alertId: string) {
  const anchor = await row('SELECT e.timestamp,e.sample,a.status FROM alerts a JOIN events e ON e.owner=a.owner AND e.id=a.event_id WHERE a.owner=? AND a.id=?', owner, alertId);
  if (!anchor) throw new APIError(404, 'Alert not found.');
  if (anchor.status === 'false_positive') throw new APIError(409, 'This alert was marked as a false alarm, so it is not part of an incident.');
  const at = Date.parse(anchor.timestamp), recent = new Date(Date.now() - STORY_DAYS * 24 * HOUR).toISOString();
  let from = recent, { list: all, cut } = await alerts(owner, anchor.sample, recent);
  if (!all.some(a => a.alert_id === alertId)) {
    // Older than the list, or beyond its limit: look at the days around this alert instead.
    from = new Date(at - MAX_SPAN_HOURS * HOUR).toISOString();
    ({ list: all, cut } = await alerts(owner, anchor.sample, from, new Date(at + MAX_SPAN_HOURS * HOUR).toISOString()));
  }
  const who = await knownPeople(owner, from, anchor.sample), group = groupAlerts(all, who).find(g => g.some(a => a.alert_id === alertId)) as AlertRow[] | undefined;
  if (!group) throw new APIError(409, 'There are too many alerts around this time to build a story. Mark false alarms first.');
  const persons = new Set(group.map(a => personOf(a.user, who)).filter(Boolean));
  const accounts = [...new Set([...[...who].filter(([, person]) => persons.has(person)).map(([a]) => a), ...group.map(a => accountName(a.user))])].filter(Boolean).slice(0, 40);
  const machines = [...new Set(group.map(a => computer(a.host).toLowerCase()).filter(Boolean))].slice(0, 40), marks = (values: string[]) => values.map(() => '?').join(',') || "''";
  const around = await rows('SELECT ' + cols + ' FROM events e LEFT JOIN alerts a ON a.owner=e.owner AND a.event_id=e.id WHERE e.owner=? AND e.sample=? AND e.timestamp>=? AND e.timestamp<=?' +
    ` AND (lower(e.host) IN (${marks(machines)}) OR lower(e.user) IN (${marks(accounts)})) AND ((e.risk>=30 AND a.id IS NULL) OR (e.action='authentication' AND e.outcome='success' AND e.timestamp<=?)) ORDER BY e.timestamp,e.id LIMIT ` + (AROUND + 1),
    owner, anchor.sample, new Date(Date.parse(group[0].timestamp) - BEFORE).toISOString(), group.at(-1)!.timestamp, ...machines, ...accounts, group[0].timestamp);
  return { ...buildStory(group, around.slice(0, AROUND).map(story), who, cut || around.length > AROUND), sample: anchor.sample, maybe: possiblyRelated(group, all as AlertRow[]) };
}
