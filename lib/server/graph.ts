import { identity } from '../identity';
import { computer } from '../services';
import { fileHashes, sourceAddress } from '../link-keys';
import { APIError, row, rows, type Row } from './core';
import { joins } from './queries';

// A bounded relationship graph around one alert. Alerts connect when they share a host, account,
// source address or file hash within GRAPH_HOURS of each other, in the same workspace and the same sample
// or live scope. The graph is context for an analyst and never changes risk. Shared values suggest, but never prove, that alerts belong to one incident.
export const GRAPH_HOURS = 72;
export const GRAPH_DEPTH = 2;
export const GRAPH_PER_ALERT = 10;
export const GRAPH_MAX_NODES = 25;
const HOUR_MS = 3_600_000;

export type GraphNode = { id: string; title: string; severity: string; risk: number; status: string;
  host: string; user: string; event_timestamp: string; sample: number; depth: number };
// Link keys are compared on the server. Only a value two alerts share is returned, on their edge.
export type LinkNode = GraphNode & { src_ip?: string; hashes?: string[] };
export type Reason = { type: 'host' | 'account' | 'source_ip' | 'file_hash'; value: string };
export type GraphEdge = { from: string; to: string; reasons: Reason[]; gap_minutes: number };

const key = (value: unknown) => typeof value === 'string' ? identity(value).toLowerCase() : '';

type Keys = Pick<LinkNode, 'host' | 'user' | 'src_ip' | 'hashes'>;
export function reasons(a: Keys, b: Keys): Reason[] {
  const out: Reason[] = [];
  const host = (value: unknown) => typeof value === 'string' ? computer(value).toLowerCase() : '';
  if (host(a.host) && host(a.host) === host(b.host)) out.push({ type: 'host', value: identity(a.host) });
  if (key(a.user) && key(a.user) === key(b.user)) out.push({ type: 'account', value: identity(a.user) });
  const ip = sourceAddress(a.src_ip);
  if (ip && ip === sourceAddress(b.src_ip)) out.push({ type: 'source_ip', value: ip });
  const hash = a.hashes?.find(h => b.hashes?.includes(h));
  if (hash) out.push({ type: 'file_hash', value: hash });
  return out;
}

const publicNode = (n: LinkNode): GraphNode => ({ id: n.id, title: n.title, severity: n.severity, risk: n.risk, status: n.status,
  host: n.host, user: n.user, event_timestamp: n.event_timestamp, sample: n.sample, depth: n.depth });

/**
 * Breadth-first expansion with a visited set, so cycles become edges and are never expanded twice.
 * `neighbours` must return only alerts in the root's workspace and scope.
 */
export async function expandGraph(root: LinkNode, neighbours: (node: LinkNode, exclude: string[]) => Promise<LinkNode[]>) {
  const nodes = new Map<string, LinkNode>([[root.id, { ...root, depth: 0 }]]);
  const edges = new Map<string, GraphEdge>();
  let truncated = false;
  let frontier = [nodes.get(root.id)!];
  for (let depth = 1; depth <= GRAPH_DEPTH && frontier.length; depth++) {
    const next: LinkNode[] = [];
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
  return { root: root.id, nodes: [...nodes.values()].map(publicNode), edges: [...edges.values()], truncated,
    unexpanded: frontier.map(n => n.id),
    limits: { hours: GRAPH_HOURS, depth: GRAPH_DEPTH, per_alert: GRAPH_PER_ALERT, max_nodes: GRAPH_MAX_NODES } };
}

// Missing identities never match: an empty key is replaced by a value no row can hold.
const NONE = '\u0000';
const cols = 'a.id,a.title,a.severity,a.risk,a.status,e.host,e.user,e.timestamp AS event_timestamp,e.sample,e.src_ip,e.raw';
function hashesIn(raw: unknown): string[] {
  try {
    const value: unknown = typeof raw === 'string' ? JSON.parse(raw) : null;
    return value && typeof value === 'object' ? fileHashes(value as Record<string, unknown>) : [];
  } catch { return []; }
}
const asNode = (r: Row): LinkNode => ({ id: r.id, title: r.title, severity: r.severity, risk: r.risk, status: r.status,
  host: r.host, user: r.user, event_timestamp: r.event_timestamp, sample: r.sample ? 1 : 0, depth: 0, src_ip: r.src_ip, hashes: hashesIn(r.raw) });

export async function alertGraph(owner: string, alertId: string) {
  const start = await row('SELECT ' + cols + ' FROM ' + joins + ' WHERE a.owner=? AND a.id=?', owner, alertId);
  if (!start) throw new APIError(404, 'Alert not found.');
  const root = asNode(start);
  return expandGraph(root, async (node, exclude) => {
    const host = computer(node.host).toLowerCase() || NONE, user = key(node.user) || NONE, ip = sourceAddress(node.src_ip), hashes = node.hashes ?? [];
    if (host === NONE && user === NONE && !ip && !hashes.length) return [];
    // An address is compared as stored, in its normal form and as a mapped IPv4 address.
    const addresses = ip ? [ip, node.src_ip!.trim().toLowerCase(), '::ffff:' + ip] : [];
    // The text search only narrows the rows. reasons() confirms each hash in a recognised field.
    const weak = [...(ip ? ['lower(e.src_ip) IN (?,?,?)'] : []), ...hashes.map(() => 'instr(lower(e.raw),?)>0')];
    const at = Date.parse(node.event_timestamp);
    const from = new Date(at - GRAPH_HOURS * HOUR_MS).toISOString(), to = new Date(at + GRAPH_HOURS * HOUR_MS).toISOString();
    // Host and account links come first, so a busy gateway or common file cannot crowd them out.
    const found = await rows('SELECT ' + cols + ' FROM ' + joins +
      ' WHERE a.owner=? AND e.sample=? AND e.timestamp BETWEEN ? AND ? AND a.id NOT IN (' + exclude.map(() => '?').join(',') + ')' +
      ' AND (' + ['lower(e.host)=?', 'lower(e.user)=?', ...weak].join(' OR ') + ')' +
      ' ORDER BY CASE WHEN lower(e.host)=? OR lower(e.user)=? THEN 0 ELSE 1 END,abs(julianday(e.timestamp)-julianday(?)),a.id LIMIT ?',
      owner, root.sample, from, to, ...exclude, host, user, ...addresses, ...hashes, host, user, node.event_timestamp, GRAPH_PER_ALERT);
    return found.map(asNode);
  });
}
