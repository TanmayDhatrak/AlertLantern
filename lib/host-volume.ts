import type { Evidence, SecurityEvent } from "./types";
import { identity } from "./identity";
import { isService } from "./services";
import { BASELINE_DAYS, MIN_DAYS, MIN_HISTORY, VOLUME_FACTOR, VOLUME_MARGIN } from "./behavior";

// Host volume uses stored hourly counts rather than event rows. Reads depend on the number of hosts and
// days, not on how many events a host sends. One instance covers one workspace and one sample or live scope.
export type HostDay = { host: string; day: string; hours: number[] };

export const hostKey = (value: string) => identity(value).toLowerCase();
/** The UTC day of an ISO timestamp, "YYYY-MM-DD", and the day a number of days earlier. */
export const dayOf = (timestamp: string, daysBefore = 0) =>
  new Date(Date.parse(timestamp) - daysBefore * 86_400_000).toISOString().split("T")[0];
const HOUR_MS = 3_600_000;
const hourOf = (timestamp: string) => Math.floor(Date.parse(timestamp) / HOUR_MS);

export class HostVolume {
  // Hours are counted from the Unix epoch, so they compare and subtract as numbers.
  private readonly hours = new Map<string, Map<number, number>>();
  private readonly added = new Map<string, HostDay>();

  constructor(stored: HostDay[] = []) {
    for (const row of stored) {
      const start = hourOf(row.day + "T00:00:00.000Z");
      row.hours.forEach((n, h) => { if (n) this.count(row.host, start + h, n); });
    }
  }

  private count(host: string, hour: number, n: number) {
    const hours = this.hours.get(host) ?? new Map<number, number>();
    this.hours.set(host, hours);
    hours.set(hour, (hours.get(hour) ?? 0) + n);
  }

  /** Records an accepted event. Events without a known host are not counted. */
  add(event: Pick<SecurityEvent, "host" | "timestamp">) {
    const host = hostKey(event.host);
    if (!host) return;
    this.count(host, hourOf(event.timestamp), 1);
    const day = dayOf(event.timestamp), key = host + "|" + day;
    const row = this.added.get(key) ?? { host, day, hours: Array<number>(24).fill(0) };
    row.hours[new Date(event.timestamp).getUTCHours()]++;
    this.added.set(key, row);
  }

  /** Counts added since construction, ready to be stored with the same events. */
  additions(): HostDay[] {
    return [...this.added.values()];
  }

  /**
   * Compares the event's UTC hour with the host's busiest earlier hour in the baseline period. It fires once
   * per host and hour, on the arrival that first takes the hour above the limit. Later hours are not history.
   */
  signal(event: SecurityEvent): Evidence[] {
    if (isService(event.host)) return [];
    const mine = this.hours.get(hostKey(event.host)), hour = hourOf(event.timestamp);
    const current = (mine?.get(hour) ?? 0) + 1;
    if (!mine || current <= VOLUME_MARGIN) return [];
    const days = new Set<number>();
    let total = 0, peak = 0;
    for (const [h, n] of mine) {
      if (h >= hour || h < hour - BASELINE_DAYS * 24) continue;
      total += n;
      peak = Math.max(peak, n);
      days.add(Math.floor(h / 24));
    }
    if (total < MIN_HISTORY || days.size < MIN_DAYS) return [];
    const limit = Math.max(peak * VOLUME_FACTOR, peak + VOLUME_MARGIN);
    if (current !== limit + 1) return [];
    return [{ engine: "behavior", title: "Unusual event volume on this host", score: 30,
      detail: `${current} events in this UTC hour. The busiest earlier hour in ${total} events over ${days.size} days held ${peak}. Check for batch jobs, log replays and collector backlogs.` }];
  }
}
