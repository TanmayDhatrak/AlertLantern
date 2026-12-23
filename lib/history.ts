import type { Finding, SecurityEvent } from './types';
import type { Context } from './engine';
import { BUILDUP_SIGNAL, warningTitles } from './buildup';

/** Adds one analyzed event to the history, so that later events in the same batch, test or drill can be compared with it. */
export function remember(context: Context, event: SecurityEvent, finding: Finding) {
  const { timestamp, host, user, src_ip, outcome, sample } = event;
  if (event.action === 'authentication' && outcome === 'success' && event.country) (context.signIns ??= []).push({ timestamp, user, country: event.country, src_ip, sample });
  if (event.action === 'dns' && event.domain) (context.lookups ??= []).push({ timestamp, host, src_ip, domain: event.domain, outcome, sample });
  const titles = warningTitles(finding.evidence);
  if (titles.length && (finding.risk < 55 || titles.includes(BUILDUP_SIGNAL))) (context.warnings ??= []).push({ timestamp, host, user, titles, sample });
}
