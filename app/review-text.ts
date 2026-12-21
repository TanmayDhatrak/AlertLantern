// Plain-language text for the investigator's route record and citation sources. Pure, so it is unit tested.
type Route = { requested?: unknown; used?: unknown; reason?: unknown };
type Source = { kind?: unknown; ids?: unknown };
type TimelineRow = { id?: unknown; timestamp?: unknown; event_timestamp?: unknown; title?: unknown; action?: unknown; outcome?: unknown };

const asked: Record<string, string> = {
  evidence: 'You asked for the evidence summary',
  auto: 'You asked for automatic mode',
  local: 'You asked for the local model',
  hosted: 'You asked for the hosted model',
};
const model: Record<string, string> = { local: 'local model', hosted: 'hosted model' };

/** Explains which source produced the answer and why. Unknown values give a neutral sentence. */
export function routeText(route: Route | null | undefined): string {
  const requested = String(route?.requested ?? ''), used = String(route?.used ?? ''), reason = String(route?.reason ?? '');
  const start = asked[requested];
  if (!start) return 'The route for this answer was not recorded.';
  switch (reason) {
    case 'evidence-requested':
      return start + '. No model was contacted.';
    case 'not-configured':
      return start + ', but no ' + (requested === 'hosted' ? 'hosted' : 'local') + ' model is configured. This is the evidence summary.';
    case 'no-valid-selection':
      return start + '. The ' + (model[used] || 'model') + ' gave no valid choice, so this is the evidence summary.';
    case 'model-selected':
      return start + '. The ' + (model[used] || 'model') + ' chose which listed check comes first. The checks and their sources come from the evidence.';
    default:
      return 'The route for this answer was not recorded.';
  }
}

export type SourceLink = { kind: 'event' | 'alert'; id: string; label: string };
const safeId = (value: unknown) => typeof value === 'string' && /^[A-Za-z0-9_-]{1,100}$/.test(value) ? value : null;

/**
 * Links for the records behind one suggested step. Only IDs the server listed and that appear in this
 * drawer's timeline or related alerts become links, so a stale or forged ID never opens anything.
 */
export function sourceLinks(refs: unknown, sources: unknown, timeline: TimelineRow[], related: TimelineRow[],
  when: (value: unknown) => string): SourceLink[] {
  if (!Array.isArray(refs) || !sources || typeof sources !== 'object') return [];
  const events = new Map(timeline.map(row => [safeId(row.id), row]));
  const alerts = new Map(related.map(row => [safeId(row.id), row]));
  const out: SourceLink[] = [], seen = new Set<string>();
  for (const ref of refs) {
    const source = (sources as Record<string, Source>)[String(ref)];
    if (!source || !Array.isArray(source.ids)) continue;
    const kind = source.kind === 'alert' ? 'alert' : source.kind === 'event' ? 'event' : null;
    if (!kind) continue;
    for (const raw of source.ids) {
      const id = safeId(raw), row = id && (kind === 'event' ? events : alerts).get(id);
      if (!id || !row || seen.has(kind + id)) continue;
      seen.add(kind + id);
      const what = String(row.title || [row.action, row.outcome && row.outcome !== 'unknown' ? row.outcome : ''].filter(Boolean).join(' ') || kind);
      // Alerts carry their event's time as event_timestamp.
      out.push({ kind, id, label: when(row.timestamp ?? row.event_timestamp) + ' · ' + what });
    }
  }
  return out;
}
