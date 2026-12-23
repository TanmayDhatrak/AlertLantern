import type { Evidence, Finding, SecurityEvent } from './types';
import { identity } from './context-signals';
import { severityFor } from './severity';

// Learning from analyst decisions. When people keep marking the same alert as a false positive, the next one gets a
// lower priority and says why. It never disappears: an alert stays an alert, and every limit below errs on the side
// of showing it. Reopening the earlier alerts undoes the effect, because the current status is read each time.
export const LEARN_DAYS = 90;
export const LEARN_MIN = 3;
export const LEARN_STEP = 15;
/** Critical alerts keep their priority whatever was decided before. */
export const LEARN_CEILING = 90;
const ALERT_THRESHOLD = 55;
// Outside information and linked activity can change what an identical record means.
const NEVER_LOWERED = new Set(['intelligence', 'chain']);
export const FEEDBACK_SIGNAL = 'Similar alerts were marked as false positives';

type Subject = { title: string; host: string; user: string; src_ip: string; process: string; command: string };
export type Decision = Subject & { status: string; timestamp: string; evidence: Evidence[] };

const exact = (value: string) => value.trim().replace(/\s+/g, ' ');
/**
 * Two alerts are similar only when the finding, computer, account, address, program and full command all match.
 * The command keeps its addresses, encoded text and letter case, because a changed payload is a different event.
 */
export function pattern(s: Subject): string {
  const host = identity(s.host).toLowerCase();
  return host ? JSON.stringify([s.title, host, identity(s.user).toLowerCase(), identity(s.src_ip).toLowerCase(), exact(s.process).toLowerCase(), exact(s.command)]) : '';
}

export function similar(subject: Subject, decisions: Decision[]) {
  const key = pattern(subject), same = key ? decisions.filter(d => pattern(d) === key) : [];
  return { rejected: same.filter(d => d.status === 'false_positive'),
    // Anything taken seriously once cancels the lowering.
    confirmed: same.filter(d => d.status === 'investigating' || d.status === 'resolved') };
}

/** Whether the priority of this kind of alert may be lowered at all. */
export const canLower = (risk: number, evidence: Evidence[]) => risk < LEARN_CEILING && !evidence.some(e => NEVER_LOWERED.has(e.engine)) &&
  (risk > ALERT_THRESHOLD || evidence.some(e => e.title === FEEDBACK_SIGNAL));

/** Returns the finding unchanged, or with a lower risk and an entry that explains it. */
export function applyDecisions(event: SecurityEvent, finding: Finding, decisions: Decision[]): Finding {
  if (!canLower(finding.risk, finding.evidence)) return finding;
  const at = Date.parse(event.timestamp);
  const known = decisions.filter(d => Date.parse(d.timestamp) >= at - LEARN_DAYS * 86_400_000);
  const { rejected, confirmed } = similar({ ...event, title: finding.title }, known);
  if (rejected.length < LEARN_MIN || confirmed.length) return finding;
  // A kind of evidence that nobody has reviewed yet deserves a fresh look.
  const reviewed = new Set(rejected.flatMap(d => d.evidence.map(e => e.title)));
  if (finding.evidence.some(e => !reviewed.has(e.title))) return finding;
  const risk = Math.max(ALERT_THRESHOLD, finding.risk - LEARN_STEP);
  return { ...finding, risk, severity: severityFor(risk), summary: finding.summary.replace(`Risk ${finding.risk}/100`, `Risk ${risk}/100`), evidence: [...finding.evidence, { engine: 'feedback', title: FEEDBACK_SIGNAL, score: 0,
    detail: `${rejected.length} alerts with the same finding, computer, account, address and command were marked as false positives in the last ${LEARN_DAYS} days, and none was confirmed. Priority lowered from ${finding.risk} to ${risk}. The alert stays in the queue.` }] };
}
