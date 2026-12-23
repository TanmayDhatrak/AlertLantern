import { z } from 'zod';
import catalog from '../data/mitre-catalog.json';
import { analyze, component, COMPONENTS, normalize, type Context } from './engine';
import { remember } from './history';
import { SIGNIN_DAYS } from './online-signals';
import { BUILDUP_DAYS } from './buildup';
import { BASELINE_DAYS, type BaselineHistory } from './behavior';
import { HostVolume } from './host-volume';
import { CHAIN_HOURS, chainLinks, tacticsFor, type PriorAlert } from './chains';
import { WINDOW_MS } from './context-signals';
import { fieldValue } from './event-fields';
import { ancestors, LINEAGE_HOURS, LINEAGE_STEPS, type ProcessStart } from './process-tree';
import type { SecurityEvent } from './types';

export class EvaluationInputError extends Error {}
export { COMPONENTS };

const knownTechniques = new Set(catalog.techniques.map(t => t.id));
const domainPart = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const indicator = z.object({
  type: z.enum(['ip', 'domain', 'hash']),
  value: z.string().trim().min(1).max(253).toLowerCase(),
  note: z.string().max(1000).default(''),
}).strict().refine(({ type, value }) => {
  if (type === 'ip') return z.string().ip().safeParse(value).success;
  if (type === 'hash') return [32, 40, 64, 128].includes(value.length) && /^[a-f0-9]+$/.test(value);
  return value.includes('.') && value.split('.').every(part => domainPart.test(part));
});

const fixture = z.object({
  label: z.boolean().optional(),
  event: z.record(z.unknown()),
  sequence: z.string().trim().min(1).max(100).optional(),
  techniques: z.array(z.string().refine(id => knownTechniques.has(id))).max(32).optional(),
  indicators: z.array(indicator).max(100).default([]),
  // Replay-only rows build history but are never scored.
  warmup: z.boolean().optional(),
  // Resampling unit for intervals, such as a host or capture. Defaults to the sequence, else the row.
  cluster: z.string().trim().min(1).max(200).optional(),
  family: z.string().trim().min(1).max(100).optional(),
  incident: z.string().trim().min(1).max(200).optional(),
}).strict();

export type EvaluationOptions = {
  /** "window" (default) replays ten-minute history only. "full" adds behaviour baselines and multi-stage chains. */
  pipeline?: 'window' | 'full';
  /** Components to switch off for ablation. */
  disable?: string[];
  /** Cluster bootstrap resamples. Zero skips the bootstrap. */
  resamples?: number;
  seed?: number;
  /** Include per-row results. Large offline runs can omit them. */
  rows?: boolean;
};
const optionsSchema = z.object({
  pipeline: z.enum(['window', 'full']).default('window'),
  disable: z.array(z.enum(COMPONENTS)).max(COMPONENTS.length).default([]),
  resamples: z.number().int().min(0).max(10000).default(0),
  seed: z.number().int().min(0).max(2 ** 31 - 1).default(20261220),
  rows: z.boolean().default(true),
}).strict();

function ratio(numerator: number, denominator: number) {
  return denominator ? numerator / denominator : null;
}

function metrics(tp: number, fp: number, fn: number) {
  return {
    tp, fp, fn,
    precision: ratio(tp, tp + fp),
    recall: ratio(tp, tp + fn),
    f1: ratio(2 * tp, 2 * tp + fp + fn),
  };
}

/** Two-sided 95% Wilson score interval for a proportion. */
export function wilson(successes: number, trials: number, z = 1.959964) {
  if (!trials) return null;
  const p = successes / trials, d = 1 + z * z / trials;
  const centre = (p + z * z / (2 * trials)) / d;
  const half = z * Math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / d;
  return [Math.max(0, centre - half), Math.min(1, centre + half)] as [number, number];
}

/** Precision at another prevalence, from recall and the false-positive rate. */
export function precisionAt(prevalence: number, recall: number | null, fpr: number | null) {
  if (recall === null || fpr === null) return null;
  const hits = prevalence * recall, alarms = hits + (1 - prevalence) * fpr;
  return alarms ? hits / alarms : null;
}

function prng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const percentile = (sorted: number[], q: number) => sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] : null;

type Counts = { tp: number; fp: number; fn: number; tn: number };
/** Percentile intervals from resampling whole clusters, since rows within a host or sequence are correlated. */
export function clusterBootstrap(clusters: Counts[], resamples: number, seed: number) {
  if (!resamples || !clusters.length) return null;
  const random = prng(seed);
  const series = { precision: [] as number[], recall: [] as number[], f1: [] as number[], falsePositivesPer10000: [] as number[] };
  for (let r = 0; r < resamples; r++) {
    let tp = 0, fp = 0, fn = 0, tn = 0;
    for (let i = 0; i < clusters.length; i++) {
      const c = clusters[Math.floor(random() * clusters.length)];
      tp += c.tp; fp += c.fp; fn += c.fn; tn += c.tn;
    }
    const m = metrics(tp, fp, fn), rate = ratio(fp * 10000, fp + tn);
    if (m.precision !== null) series.precision.push(m.precision);
    if (m.recall !== null) series.recall.push(m.recall);
    if (m.f1 !== null) series.f1.push(m.f1);
    if (rate !== null) series.falsePositivesPer10000.push(rate);
  }
  const interval = (values: number[]) => {
    values.sort((a, b) => a - b);
    return values.length ? [percentile(values, 0.025), percentile(values, 0.975)] : null;
  };
  return { method: 'cluster bootstrap, percentile', resamples, seed, clusters: clusters.length,
    precision: interval(series.precision), recall: interval(series.recall), f1: interval(series.f1),
    falsePositivesPer10000: interval(series.falsePositivesPer10000) };
}

function prepare(input: unknown, index: number) {
  const parsed = fixture.safeParse(input);
  if (!parsed.success) {
    const field = parsed.error.issues[0].path[0];
    const name = typeof field === 'string' ? field : 'fixture';
    throw new EvaluationInputError('Invalid ' + name + ' at fixture index ' + index + '.');
  }
  const { label, event: raw, sequence, techniques, indicators, warmup, cluster, family, incident } = parsed.data;
  if (!warmup && label === undefined) throw new EvaluationInputError('Invalid label at fixture index ' + index + '.');
  if (warmup && !sequence) throw new EvaluationInputError('Warm-up rows need a sequence at fixture index ' + index + '.');
  let event: SecurityEvent;
  try {
    event = normalize(raw);
  } catch {
    throw new EvaluationInputError('Invalid event content or timestamp at fixture index ' + index + '.');
  }
  // A generated ingestion timestamp would make replay depend on the clock.
  if (sequence && !fieldValue(event.raw, 'timestamp', '@timestamp', 'TimeCreated',
    'TimeCreated.SystemTime', 'Event.System.TimeCreated.SystemTime', 'eventTime', 'ts')) {
    throw new EvaluationInputError('Sequence events require a timestamp at fixture index ' + index + '.');
  }
  event.id = 'fixture-' + index;
  return { index, label: label ?? false, event, sequence, techniques, indicators, warmup: !!warmup,
    cluster: cluster ?? (sequence ? 'sequence:' + sequence : 'row:' + index), family: family ?? (label ? 'unspecified' : 'benign'),
    incident, time: Date.parse(event.timestamp) };
}

// Per-sequence history, pruned by time. Pruning matches the windows each engine already applies.
type History = { recent: SecurityEvent[]; baseline: BaselineHistory[]; alerts: PriorAlert[]; volume: HostVolume; context: Required<Context>; starts: (ProcessStart & { host: string })[] };
const emptyHistory = (): History => ({ recent: [], baseline: [], alerts: [], volume: new HostVolume(), context: { custom: [], signIns: [], lookups: [], warnings: [] }, starts: [] });
function prune<T extends { timestamp: string }>(list: T[], from: number) {
  let drop = 0;
  while (drop < list.length && Date.parse(list[drop].timestamp) < from) drop++;
  if (drop) list.splice(0, drop);
}

export function evaluate(fixtures: unknown, input: EvaluationOptions = {}, maxFixtures = 500) {
  const parsedOptions = optionsSchema.safeParse(input);
  if (!parsedOptions.success) throw new EvaluationInputError('Invalid evaluation options.');
  const options = parsedOptions.data;
  if (!Array.isArray(fixtures) || fixtures.length < 1 || fixtures.length > maxFixtures) {
    throw new EvaluationInputError('Provide between 1 and ' + maxFixtures.toLocaleString('en-US') + ' labeled fixtures.');
  }
  const full = options.pipeline === 'full', disabled = new Set<string>(options.disable);
  const ordered = fixtures.map(prepare).sort((a, b) => a.time - b.time || a.index - b.index);
  if (!ordered.some(f => !f.warmup)) throw new EvaluationInputError('At least one fixture must be scored.');
  const history = new Map<string, History>();
  const incidents = new Map<string, string>();
  let tp = 0, tn = 0, fp = 0, fn = 0, annotated = 0, indicatorRows = 0, warmupRows = 0;
  let techniqueTP = 0, techniqueFP = 0, techniqueFN = 0;
  let links = 0, sameIncident = 0, unlabeledLinks = 0;
  const times: number[] = [];
  const clusters = new Map<string, Counts>();
  const families = new Map<string, Counts>();
  const incidentRows = new Map<string, { time: number; chained: boolean; techniques: string[] }[]>();
  const rows = [];
  for (const f of ordered) {
    const { index, label, event, sequence, techniques, indicators } = f;
    if (f.incident) incidents.set(event.id!, f.incident);
    const h = (sequence ? history.get(sequence) : undefined) ?? emptyHistory();
    if (sequence) history.set(sequence, h);
    prune(h.recent, f.time - WINDOW_MS);
    prune(h.context.lookups, f.time - WINDOW_MS);
    if (full) {
      prune(h.baseline, f.time - BASELINE_DAYS * 86_400_000);
      prune(h.alerts, f.time - CHAIN_HOURS * 3_600_000);
      prune(h.starts, f.time - LINEAGE_STEPS * LINEAGE_HOURS * 3_600_000);
      prune(h.context.signIns, f.time - SIGNIN_DAYS * 86_400_000);
      prune(h.context.warnings, f.time - BUILDUP_DAYS * 86_400_000);
    }
    const start = performance.now();
    const finding = analyze(event, h.recent, indicators, full ? h.baseline : [], full ? h.alerts : [], disabled, full ? h.volume : undefined,
      full && event.parent_id ? ancestors(event as ProcessStart, h.starts.filter(s => s.host === event.host)) : [],
      full ? h.context : { lookups: h.context.lookups });
    const elapsed = performance.now() - start;
    const predicted = finding.risk >= 55;
    const chained = finding.evidence.some(e => e.engine === 'chain');
    // Linked alerts are recomputed from the same prior list the engine saw.
    const linked = chained ? chainLinks(event, h.alerts) : [];
    if (sequence) {
      h.recent.push(event);
      remember(h.context, event, finding);
      if (full) {
        h.baseline.push(event);
        h.volume.add(event);
        if (event.process_id) h.starts.push(event as ProcessStart & { host: string });
        if (predicted) h.alerts.push({ id: event.id!, title: finding.title, timestamp: event.timestamp, host: event.host,
          user: event.user, techniques: finding.techniques, sample: event.sample });
      }
    }
    if (f.warmup) { warmupRows++; continue; }

    times.push(elapsed);
    if (indicators.length) indicatorRows++;
    const counts = (map: Map<string, Counts>, key: string) => {
      const c = map.get(key) ?? { tp: 0, fp: 0, fn: 0, tn: 0 };
      map.set(key, c);
      return c;
    };
    const outcome = predicted ? (label ? 'tp' : 'fp') : (label ? 'fn' : 'tn');
    if (outcome === 'tp') tp++; else if (outcome === 'fp') fp++; else if (outcome === 'fn') fn++; else tn++;
    counts(clusters, f.cluster)[outcome]++;
    counts(families, f.family)[outcome]++;

    for (const link of linked) {
      links++;
      const mine = incidents.get(event.id!), theirs = incidents.get(link.id);
      if (!mine || !theirs) unlabeledLinks++;
      else if (mine === theirs) sameIncident++;
    }
    if (f.incident && label) {
      const list = incidentRows.get(f.incident) ?? [];
      list.push({ time: f.time, chained, techniques: techniques ?? [] });
      incidentRows.set(f.incident, list);
    }

    // An omitted label is unreviewed. An explicit [] means no technique applies.
    const actual = new Set(finding.techniques);
    const expected = techniques && new Set(techniques);
    if (expected) {
      annotated++;
      for (const id of actual) if (expected.has(id)) techniqueTP++; else techniqueFP++;
      for (const id of expected) if (!actual.has(id)) techniqueFN++;
    }
    rows.push({
      index, expected: label, predicted, risk: finding.risk, title: finding.title,
      techniques: [...actual], expectedTechniques: expected ? [...expected] : null,
      engines: [...new Set(finding.evidence.map(component))],
    });
  }
  rows.sort((a, b) => a.index - b.index);

  times.sort((a, b) => a - b);
  const classification = metrics(tp, fp, fn);
  const fpr = ratio(fp, fp + tn);
  // An incident qualifies when at least three malicious rows have reviewed techniques covering three tactics.
  let qualifying = 0, chainedIncidents = 0;
  for (const list of incidentRows.values()) {
    if (list.length < 3 || tacticsFor(list.flatMap(r => r.techniques)).size < 3) continue;
    qualifying++;
    if (list.reduce((last, r) => r.time >= last.time ? r : last).chained) chainedIncidents++;
  }
  const familyReport = Object.fromEntries([...families].sort(([a], [b]) => a.localeCompare(b)).map(([name, c]) => {
    const malicious = c.tp + c.fn;
    const rates = malicious >= 30 || (!malicious && c.fp + c.tn >= 30);
    return [name, { ...c, countsOnly: !rates,
      recall: rates ? ratio(c.tp, malicious) : null, recallInterval: rates ? wilson(c.tp, malicious) : null,
      falsePositivesPer10000: rates ? ratio(c.fp * 10000, c.fp + c.tn) : null }];
  }));
  const scored = tp + tn + fp + fn;
  return {
    total: scored, tn, ...classification,
    // Historical dashboard clients format this value as a number.
    f1: classification.f1 ?? 0, f1Defined: classification.f1 !== null,
    accuracy: (tp + tn) / scored,
    falsePositivesPer10000: ratio(fp * 10000, tn + fp),
    p95EngineMs: times[Math.ceil(times.length * 0.95) - 1],
    sequences: history.size, indicatorRows,
    mitre: { annotated, ...metrics(techniqueTP, techniqueFP, techniqueFN) },
    pipeline: options.pipeline, disabled: [...disabled].sort(), warmupRows,
    intervals: {
      wilson: { precision: wilson(tp, tp + fp), recall: wilson(tp, tp + fn),
        falsePositiveRate: wilson(fp, fp + tn) },
      bootstrap: clusterBootstrap([...clusters.values()], options.resamples, options.seed),
    },
    prevalence: Object.fromEntries([0.001, 0.01, 0.05].map(p => [String(p), precisionAt(p, classification.recall, fpr)])),
    families: familyReport,
    incidents: { links, linkPrecision: ratio(sameIncident, links - unlabeledLinks), unlabeledLinks,
      qualifying, recall: ratio(chainedIncidents, qualifying) },
    rows: options.rows ? rows : [], rowsOmitted: !options.rows,
    disclaimer: 'Engine-only evaluation. Not independent validation. Built-in cases overlap rule design. Custom labels and source data need separate review. Timing excludes normalization, storage, network and UI.',
  };
}
