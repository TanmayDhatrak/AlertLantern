import type { Evidence, SecurityEvent } from './types';
import { computer } from './services';
import { accountName } from './entities';

// Slow attacks often leave only small warnings, each below the alert threshold. When several different ones pile up on
// one computer or account over days, this raises a single alert that lists them.
export const BUILDUP_DAYS = 7;
export const BUILDUP_KINDS = 4;
export const BUILDUP_MIN_DAYS = 2;
export const BUILDUP_SIGNAL = 'Several small warnings over days';
export const WARNING = 30;
const ALERT = 55, DAY = 86_400_000;
/** An earlier event with evidence that did not raise an alert, or that raised this one. */
export type Warning = { timestamp: string; host: string; user: string; titles: string[]; sample: boolean };

export const warningTitles = (evidence: Evidence[]) => [...new Set(evidence.filter(e => e.score >= WARNING && e.engine !== 'feedback').map(e => e.title))];

export function buildupSignal(event: SecurityEvent, evidence: Evidence[], earlier: Warning[]): Evidence[] {
  const now = warningTitles(evidence);
  // An event that already raises an alert needs no help, and one without a warning adds nothing.
  if (!now.length || evidence.some(e => e.score >= ALERT)) return [];
  const at = Date.parse(event.timestamp);
  const period = earlier.filter(w => w.sample === event.sample && w.timestamp <= event.timestamp && Date.parse(w.timestamp) >= at - BUILDUP_DAYS * DAY);
  const groups = [['computer', (e: { host: string; user: string }) => computer(e.host).toLowerCase()], ['account', (e: { host: string; user: string }) => accountName(e.user)]] as const;
  for (const [name, key] of groups) {
    const mine = key(event);
    if (!mine) continue;
    const same = period.filter(w => key(w) === mine);
    // Reported once in the period. New warnings still count towards the risk score.
    if (same.some(w => w.titles.includes(BUILDUP_SIGNAL))) continue;
    const kinds = new Set([...now, ...same.flatMap(w => w.titles)]), days = new Set([event, ...same].map(w => w.timestamp.slice(0, 10)));
    if (kinds.size < BUILDUP_KINDS || days.size < BUILDUP_MIN_DAYS) continue;
    return [{ engine: 'buildup', title: BUILDUP_SIGNAL, score: 60,
      detail: `${kinds.size} different warnings about this ${name} on ${days.size} days within ${BUILDUP_DAYS} days, none strong enough for its own alert: ${[...kinds].slice(0, 6).join('; ')}. New staff, a new computer or a software rollout can also cause this.` }];
  }
  return [];
}
