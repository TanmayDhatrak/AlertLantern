import { accountName, entityRisk, people, RISK_DAYS, HALF_LIFE_DAYS, type RiskRow } from '../entities';
import type { Evidence } from '../types';
import { rows } from './core';
import { scopeSQL } from './queries';

const ROWS = 5000, SHOWN = 100;
/** Every account name seen in the period, so that two people with the same short name are never joined. */
export async function knownPeople(owner: string, from: string, sample: number | null) {
  const names = await rows('SELECT DISTINCT lower(e.user) AS name FROM events e WHERE e.owner=? AND e.timestamp>=?' + scopeSQL(sample) + ' LIMIT ' + ROWS, owner, from);
  // With an incomplete list, two people could look like one. Then every spelling stays separate.
  return names.length === ROWS ? new Map<string, string>() : people(names.map(n => accountName(n.name)));
}
/** People and computers by risk, highest first. Read-only: nothing is stored and no event changes. */
export async function entities(owner: string, sample: number | null) {
  const now = Date.now(), from = new Date(now - RISK_DAYS * 86_400_000).toISOString();
  const found = await rows('SELECT e.id,e.timestamp,e.host,e.user,e.risk,e.evidence,a.id AS alert_id,a.status FROM events e LEFT JOIN alerts a ON a.owner=e.owner AND a.event_id=e.id WHERE e.owner=? AND e.timestamp>=? AND e.risk>=30' +
    scopeSQL(sample) + ' ORDER BY e.timestamp DESC,e.id LIMIT ' + (ROWS + 1), owner, from);
  const list: RiskRow[] = found.slice(0, ROWS).map(r => {
    let evidence: Evidence[] = [];
    try { const parsed: unknown = JSON.parse(r.evidence); if (Array.isArray(parsed)) evidence = parsed; } catch { /* An unreadable record adds nothing. */ }
    return { id: r.id, timestamp: r.timestamp, host: r.host, user: r.user, risk: r.risk, evidence, alert_id: r.alert_id, status: r.status };
  });
  const all = entityRisk(list, now, await knownPeople(owner, from, sample));
  return { entities: all.slice(0, SHOWN), total: all.length, days: RISK_DAYS, half_life: HALF_LIFE_DAYS, truncated: found.length > ROWS };
}
