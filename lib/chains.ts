import catalog from "../data/mitre-catalog.json" with { type: "json" };
import type { Evidence, SecurityEvent } from "./types";
import { identity } from "./identity";
import { computer } from "./services";

// Longer correlation: an alert is linked to earlier alerts that share its host or account within a
// fixed window in the same sample or live scope. Shared entities and timing suggest, but never prove,
// that alerts belong to one incident.
export const CHAIN_HOURS = 72;
export const CHAIN_MIN_ALERTS = 3;
export const CHAIN_MIN_TACTICS = 3;
// One technique can belong to several tactics, so repeats of a single alert must not look like several stages.
export const CHAIN_MIN_TECHNIQUES = 3;
const HOUR_MS = 3_600_000;

export type PriorAlert = { id: string; title: string; timestamp: string; host: string; user: string;
  techniques: string[]; sample: boolean };
export type ChainLink = { id: string; title: string; timestamp: string; reasons: string[] };

const tacticsById = new Map(catalog.techniques.map(t => [t.id, t.tactics as string[]]));
export function tacticsFor(techniques: string[]) {
  const out = new Set<string>();
  for (const id of techniques) for (const t of tacticsById.get(id) || tacticsById.get(id.split(".")[0]) || []) out.add(t);
  return out;
}
const key = (value: string) => identity(value).toLowerCase();

/** Earlier alerts in scope and window that share the event's host or account, with the reason for each link. */
export function chainLinks(event: SecurityEvent, prior: PriorAlert[]): ChainLink[] {
  const host = computer(event.host).toLowerCase(), account = key(event.user), at = Date.parse(event.timestamp);
  if (!host && !account) return [];
  const links: ChainLink[] = [];
  for (const a of prior) {
    const time = Date.parse(a.timestamp);
    if (a.sample !== event.sample || !(time < at) || time < at - CHAIN_HOURS * HOUR_MS) continue;
    const reasons = [];
    if (host && key(a.host) === host) reasons.push("shared host " + identity(a.host));
    if (account && key(a.user) === account) reasons.push("shared account " + identity(a.user));
    if (reasons.length) links.push({ id: a.id, title: a.title, timestamp: a.timestamp, reasons });
  }
  return links.sort((x, y) => x.timestamp.localeCompare(y.timestamp));
}

export function chainSignal(event: SecurityEvent, techniques: string[], prior: PriorAlert[]): Evidence[] {
  if (!techniques.length || !prior.length) return [];
  const links = chainLinks(event, prior);
  const byId = new Map(prior.map(a => [a.id, a]));
  const tactics = tacticsFor(techniques);
  for (const link of links) for (const t of tacticsFor(byId.get(link.id)!.techniques)) tactics.add(t);
  const different = new Set([...techniques, ...links.flatMap(l => byId.get(l.id)!.techniques)].map(id => id.split(".")[0]));
  if (links.length + 1 < CHAIN_MIN_ALERTS || tactics.size < CHAIN_MIN_TACTICS || different.size < CHAIN_MIN_TECHNIQUES) return [];
  const hours = Math.max(1, Math.round((Date.parse(event.timestamp) - Date.parse(links[0].timestamp)) / HOUR_MS));
  const shown = links.slice(-5).map(l => `${l.title} at ${l.timestamp} (${l.reasons.join(", ")})`).join("; ");
  return [{ engine: "chain", title: "Multi-stage activity across related alerts", score: 80,
    detail: `${links.length} earlier alert(s) within ${hours} hour(s) share this host or account, covering ${tactics.size} ATT&CK tactics: ${[...tactics].sort().join(", ")}. Latest links: ${shown}. Confirm the sessions are related before treating them as one incident.` }];
}
