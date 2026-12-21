import { identity } from '../context-signals';
import { APIError, row, rows, type Row } from './core';
import { joins } from './queries';

// A bounded relationship graph around one alert. Alerts connect when they share a host or account
// within GRAPH_HOURS of each other, in the same workspace and the same sample or live scope.
// Shared identities suggest, but never prove, that alerts belong to one incident.
export const GRAPH_HOURS = 72;
export const GRAPH_DEPTH = 2;
export const GRAPH_PER_ALERT = 10;
export const GRAPH_MAX_NODES = 25;
const HOUR_MS = 3_600_000;

export type GraphNode = { id: string; title: string; severity: string; risk: number; status: string;
  host: string; user: string; event_timestamp: string; sample: number; depth: number };
export type Reason = { type: 'host' | 'account'; value: string };
export type GraphEdge = { from: string; to: string; reasons: Reason[]; gap_minutes: number };
export type Neighbour = GraphNode;

const key = (value: unknown) => typeof value === 'string' ? identity(value).toLowerCase() : '';

export function reasons(a: Pick<GraphNode, 'host' | 'user'>, b: Pick<GraphNode, 'host' | 'user'>): Reason[] {
  const out: Reason[] = [];
  if (key(a.host) && key(a.host) === key(b.host)) out.push({ type: 'host', value: identity(a.host) });
  if (key(a.user) && key(a.user) === key(b.user)) out.push({ type: 'account', value: identity(a.user) });
  return out;
}

/**
 * Breadth-first expansion with a visited set, so cycles become edges and are never expanded twice.
 * `neighbours` must return only alerts in the root's workspace and scope.
 */
export async function expandGraph(root: GraphNode, neighbours: (node: GraphNode, exclude: string[]) => Promise<Neighbour[]>) {
  const nodes = new Map<string, GraphNode>([[root.id, { ...root, depth: 0 }]]);
  const edges = new Map<string, GraphEdge>();
  let truncated = false;
  let frontier = [nodes.get(root.id)!];
  for (let depth = 1; depth <= GRAPH_DEPTH && frontier.length; depth++) {
    const next: GraphNode[] = [];
    for (const node of frontier) {
      for (const found of await neighbours(node, [node.id])) {
        const why = reasons(node, found);
        const gap = Math.abs(Date.parse(found.event_timestamp) - Date.parse(node.event_timestamp));
        if (!why.length || !(gap <= GRAPH_HOURS * HOUR_MS) || found.sample !== root.sample) continue;
        if (!nodes.has(found.id)) {
          if (nodes.size >= GRAPH_MAX_NODES) { truncated = true; continue; }
          const added = { ...found, depth };
          nodes.set(found.id, added);
          next.push(added);
        }
        const pair = [node.id, found.id].sort().join('|');
        if (!edges.has(pair)) edges.set(pair, { from: node.id, to: found.id, reasons: why, gap_minutes: Math.round(gap / 60_000) });
      }
    }
    frontier = next;
  }
  // Alerts at the depth limit were not expanded, so the graph may continue beyond them.
  return { root: root.id, nodes: [...nodes.values()], edges: [...edges.values()], truncated,
    unexpanded: frontier.map(n => n.id),
    limits: { hours: GRAPH_HOURS, depth: GRAPH_DEPTH, per_alert: GRAPH_PER_ALERT, max_nodes: GRAPH_MAX_NODES } };
}

const cols = 'a.id,a.title,a.severity,a.risk,a.status,e.host,e.user,e.timestamp AS event_timestamp,e.sample';
const asNode = (r: Row): GraphNode => ({ id: r.id, title: r.title, severity: r.severity, risk: r.risk, status: r.status,
  host: r.host, user: r.user, event_timestamp: r.event_timestamp, sample: r.sample ? 1 : 0, depth: 0 });

export async function alertGraph(owner: string, alertId: string) {
  const start = await row('SELECT ' + cols + ' FROM ' + joins + ' WHERE a.owner=? AND a.id=?', owner, alertId);
  if (!start) throw new APIError(404, 'Alert not found.');
  const root = asNode(start);
  return expandGraph(root, async (node, exclude) => {
    const host = key(node.host), user = key(node.user);
    if (!host && !user) return [];
    const at = Date.parse(node.event_timestamp);
    const from = new Date(at - GRAPH_HOURS * HOUR_MS).toISOString(), to = new Date(at + GRAPH_HOURS * HOUR_MS).toISOString();
    // Missing identities never match: an empty key is replaced by a value no row can hold.
    const found = await rows('SELECT ' + cols + ' FROM ' + joins +
      ' WHERE a.owner=? AND e.sample=? AND e.timestamp BETWEEN ? AND ? AND a.id NOT IN (' + exclude.map(() => '?').join(',') + ')' +
      ' AND (lower(e.host)=? OR lower(e.user)=?)' +
      ' ORDER BY abs(julianday(e.timestamp)-julianday(?)),a.id LIMIT ?',
      owner, root.sample, from, to, ...exclude, host || '\u0000', user || '\u0000', node.event_timestamp, GRAPH_PER_ALERT);
    return found.map(asNode);
  });
}
