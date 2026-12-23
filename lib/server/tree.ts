import { identity } from '../context-signals';
import { buildTree, LINEAGE_HOURS, type TreeRow } from '../process-tree';
import { APIError, row, rows } from './core';

// Read-only context for an analyst. Building a tree never changes an event or its risk.
const ROWS = 1500;
const cols = "e.id,e.timestamp,e.user,e.process,substr(e.command,1,400) AS command,e.parent,e.process_id,e.parent_id,e.risk,e.severity,a.id AS alert_id";
const source = 'events e LEFT JOIN alerts a ON a.owner=e.owner AND a.event_id=e.id';

/** The programs above and below one process event on its host, in the same workspace and sample or live scope. */
export async function processTree(owner: string, eventId: string) {
  const start = await row('SELECT ' + cols + ',e.host,e.sample,e.action FROM ' + source + ' WHERE e.owner=? AND e.id=?', owner, eventId);
  if (!start) throw new APIError(404, 'Event not found.');
  const { host, sample, action, ...target } = start;
  const limits = { hours: LINEAGE_HOURS, rows: ROWS };
  if (action !== 'process') return { root: null, shown: 0, truncated: false, sample, host, limits };
  const at = Date.parse(target.timestamp), span = LINEAGE_HOURS * 3_600_000;
  // Without a host name, two records with the same process number may come from different computers.
  const near = identity(host) && target.process_id + target.parent_id ? await rows('SELECT ' + cols + ' FROM ' + source +
    " WHERE e.owner=? AND e.sample=? AND e.host=? AND e.action='process' AND e.process_id<>'' AND e.timestamp BETWEEN ? AND ?" +
    ' ORDER BY abs(julianday(e.timestamp)-julianday(?)),e.id LIMIT ?',
    owner, sample, host, new Date(at - span).toISOString(), new Date(at + span).toISOString(), target.timestamp, ROWS + 1) : [];
  const { root, shown, recorded } = buildTree(target as TreeRow, near.slice(0, ROWS) as TreeRow[]);
  return { root: recorded ? root : null, shown, truncated: near.length > ROWS, sample, host, limits };
}
