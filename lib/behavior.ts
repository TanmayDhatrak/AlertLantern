import type { Evidence, SecurityEvent } from "./types";
import { identity } from "./context-signals";

// Behaviour baselines compare one event with the same account's or host's own recent history.
// They are explainable heuristics, not trained models, and score below the alert threshold on their own.
export const BASELINE_DAYS = 30;
export const MIN_HISTORY = 20;
export const MIN_DAYS = 3;
const DAY_MS = 86_400_000;

export type BaselineHistory = Pick<SecurityEvent, "timestamp" | "host" | "user" | "action" | "process" | "sample"> & { id?: string };

const key = (value: string) => identity(value).toLowerCase();
function processName(value: string) {
  const name = key(value).split(/[\\/]/).pop() || "";
  return name.replace(/^"+|"+$/g, "");
}

type Profile = { count: number; days: number; hours: Map<number, number>; values: Set<string> };
function profile(rows: BaselineHistory[], value: (row: BaselineHistory) => string): Profile {
  const hours = new Map<number, number>(), days = new Set<string>(), values = new Set<string>();
  for (const row of rows) {
    const at = new Date(row.timestamp);
    hours.set(at.getUTCHours(), (hours.get(at.getUTCHours()) || 0) + 1);
    days.add(row.timestamp.slice(0, 10));
    const v = value(row);
    if (v) values.add(v);
  }
  return { count: rows.length, days: days.size, hours, values };
}
const established = (p: Profile) => p.count >= MIN_HISTORY && p.days >= MIN_DAYS;

/** Prior events in the same sample scope, strictly earlier than the event and within the baseline period. */
export function priorHistory(event: SecurityEvent, history: BaselineHistory[]) {
  const at = Date.parse(event.timestamp);
  return history.filter(row => row.sample === event.sample && row !== event && (!row.id || row.id !== event.id)
    && row.timestamp < event.timestamp && Date.parse(row.timestamp) >= at - BASELINE_DAYS * DAY_MS);
}

export function behaviorSignals(event: SecurityEvent, history: BaselineHistory[]): Evidence[] {
  const account = key(event.user), host = key(event.host);
  if (!host || !history.length) return [];
  const prior = priorHistory(event, history);
  const signals: Evidence[] = [];

  if (account) {
    const mine = profile(prior.filter(row => key(row.user) === account), row => key(row.host));
    if (established(mine)) {
      const hour = new Date(event.timestamp).getUTCHours();
      // An hour counts as usual when it, or an adjacent hour, holds at least two prior events.
      const usual = [hour - 1, hour, hour + 1].some(h => (mine.hours.get((h + 24) % 24) || 0) >= 2);
      if (!usual) {
        signals.push({ engine: "behavior", title: "Activity outside this account's usual hours", score: 35,
          detail: `No comparable activity near ${String(hour).padStart(2, "0")}:00 UTC in ${mine.count} events over ${mine.days} days for this account. Check travel, shift changes and automation.` });
      }
      if (!mine.values.has(host)) {
        signals.push({ engine: "behavior", title: "Account active on an unfamiliar host", score: 40,
          detail: `This account used ${mine.values.size} other host(s) in ${mine.count} events over ${mine.days} days. Confirm the new host assignment.` });
      }
    }
  }

  const name = processName(event.process);
  if (event.action === "process" && name) {
    const hostProcesses = profile(prior.filter(row => key(row.host) === host && row.action === "process"), row => processName(row.process));
    if (established(hostProcesses) && !hostProcesses.values.has(name)) {
      signals.push({ engine: "behavior", title: "First-seen process on this host", score: 35,
        detail: `${name} is absent from ${hostProcesses.count} process events over ${hostProcesses.days} days on this host. New software and updates also cause this.` });
    }
  }
  return signals;
}
