import { z } from 'zod';
import catalog from '../data/mitre-catalog.json';
import { analyze, normalize } from './engine';
import { fieldValue } from './event-fields';
import type { SecurityEvent } from './types';

export class EvaluationInputError extends Error {}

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
  label: z.boolean(),
  event: z.record(z.unknown()),
  sequence: z.string().trim().min(1).max(100).optional(),
  techniques: z.array(z.string().refine(id => knownTechniques.has(id))).max(32).optional(),
  indicators: z.array(indicator).max(100).default([]),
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

function prepare(input: unknown, index: number) {
  const parsed = fixture.safeParse(input);
  if (!parsed.success) {
    const field = parsed.error.issues[0].path[0];
    const name = typeof field === 'string' ? field : 'fixture';
    throw new EvaluationInputError('Invalid ' + name + ' at fixture index ' + index + '.');
  }
  const { label, event: raw, sequence, techniques, indicators } = parsed.data;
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
  return { index, label, event, sequence, techniques, indicators, time: Date.parse(event.timestamp) };
}

export function evaluate(fixtures: unknown) {
  if (!Array.isArray(fixtures) || fixtures.length < 1 || fixtures.length > 500) {
    throw new EvaluationInputError('Provide between 1 and 500 labeled fixtures.');
  }
  const ordered = fixtures.map(prepare).sort((a, b) => a.time - b.time || a.index - b.index);
  const history = new Map<string, SecurityEvent[]>();
  let tp = 0, tn = 0, fp = 0, fn = 0, annotated = 0, indicatorRows = 0;
  let techniqueTP = 0, techniqueFP = 0, techniqueFN = 0;
  const times: number[] = [];
  const rows = ordered.map(({ index, label, event, sequence, techniques, indicators }) => {
    const recent = sequence ? history.get(sequence) ?? [] : [];
    const start = performance.now();
    const finding = analyze(event, recent, indicators);
    times.push(performance.now() - start);
    if (sequence) {
      recent.push(event);
      history.set(sequence, recent);
    }
    if (indicators.length) indicatorRows++;
    const predicted = finding.risk >= 55;
    if (predicted) label ? tp++ : fp++;
    else label ? fn++ : tn++;

    // An omitted label is unreviewed. An explicit [] means no technique applies.
    const actual = new Set(finding.techniques);
    const expected = techniques && new Set(techniques);
    if (expected) {
      annotated++;
      for (const id of actual) expected.has(id) ? techniqueTP++ : techniqueFP++;
      for (const id of expected) if (!actual.has(id)) techniqueFN++;
    }
    return {
      index, expected: label, predicted, risk: finding.risk, title: finding.title,
      techniques: [...actual], expectedTechniques: expected ? [...expected] : null,
    };
  }).sort((a, b) => a.index - b.index);

  times.sort((a, b) => a - b);
  const classification = metrics(tp, fp, fn);
  return {
    total: rows.length, tn, ...classification,
    // Historical dashboard clients format this value as a number.
    f1: classification.f1 ?? 0, f1Defined: classification.f1 !== null,
    accuracy: (tp + tn) / rows.length,
    falsePositivesPer10000: ratio(fp * 10000, tn + fp),
    p95EngineMs: times[Math.ceil(times.length * 0.95) - 1],
    sequences: history.size, indicatorRows,
    mitre: { annotated, ...metrics(techniqueTP, techniqueFP, techniqueFN) },
    rows,
    disclaimer: 'Engine-only evaluation. Not independent validation. Built-in cases overlap rule design. Custom labels and source data need separate review. Timing excludes normalization, storage, network and UI.',
  };
}
