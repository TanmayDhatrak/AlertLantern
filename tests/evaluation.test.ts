import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, EvaluationInputError } from '../lib/evaluation';
import { smokeFixtures } from '../lib/samples';

const quiet = { label: false, event: { message: 'Regular activity' } };
const signIn = (second: number, sequence?: string) => ({
  label: second === 4, sequence,
  event: {
    timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, second)).toISOString(),
    host: 'lab', user: 'analyst', action: 'authentication', outcome: 'failure', message: 'Sign-in',
  },
});

test('functional evaluation keeps built-in classification and separates unannotated mappings', () => {
  const r = evaluate(smokeFixtures);
  assert.deepEqual([r.tp, r.tn, r.fp, r.fn], [6, 6, 0, 0]);
  assert.equal(r.mitre.annotated, 0);
  assert.equal(r.mitre.f1, null);
  assert.equal(r.sequences, 0);
  assert.ok(r.p95EngineMs >= 0);
});

test('sequence history follows event time and stays local to the sequence and evaluation', () => {
  const failures = [0, 1, 2, 3].map(i => signIn(i, 'one'));
  const r = evaluate([signIn(4, 'one'), ...failures, signIn(5, 'two'), signIn(6), signIn(720, 'one')]);
  assert.equal(r.sequences, 2);
  assert.deepEqual(r.rows.map(row => row.index), [0, 1, 2, 3, 4, 5, 6, 7]);
  assert.deepEqual(r.rows.map(row => row.predicted), [true, false, false, false, false, false, false, false]);
  assert.ok(r.rows[0].techniques.includes('T1110'));
  assert.equal(evaluate([signIn(5, 'one')]).rows[0].predicted, false);
  assert.equal(evaluate([0, 1, 2, 3, 4].map(i => signIn(i))).tp, 0);
});

test('row-specific indicators affect only their own fixture and no indicator text is retained', () => {
  const event = { message: 'Normal connection', src_ip: '192.0.2.51' };
  const r = evaluate([
    { label: true, event, indicators: [{ type: 'ip', value: event.src_ip, note: 'internal-only' }] },
    { label: false, event },
    { label: true, event: { message: 'DNS query for test.invalid' },
      indicators: [{ type: 'domain', value: 'TEST.INVALID' }] },
  ]);
  assert.equal(r.indicatorRows, 2);
  assert.deepEqual(r.rows.map(row => row.predicted), [true, false, true]);
  assert.equal(JSON.stringify(r).includes('internal-only'), false);
  assert.equal(JSON.stringify(r).includes(event.src_ip), false);
});

test('ATT&CK micro F1 matches exact distinct IDs and treats an explicit empty list as reviewed', () => {
  const audit = { label: true, event: { source: 'windows', EventID: 1102 } };
  const r = evaluate([
    { ...audit, techniques: ['T1685.005', 'T1685.005', 'T1110'] },
    { ...audit, techniques: [] }, audit, { ...quiet, techniques: ['T1110'] },
  ]);
  assert.deepEqual(r.mitre, {
    annotated: 3, tp: 1, fp: 1, fn: 2, precision: 0.5, recall: 1 / 3, f1: 0.4,
  });
  assert.equal(r.rows[2].expectedTechniques, null);
  assert.deepEqual(r.rows[1].expectedTechniques, []);
});

test('classification reports missed positives, false alarms and missing denominators', () => {
  const allNegative = evaluate([quiet]);
  assert.equal(allNegative.f1Defined, false);
  assert.equal(allNegative.precision, null);
  assert.equal(allNegative.recall, null);
  const miss = evaluate([{ ...quiet, label: true }]);
  assert.equal(miss.fn, 1);
  assert.equal(miss.f1Defined, true);
  assert.equal(miss.f1, 0);
  assert.equal(miss.falsePositivesPer10000, null);
  const alert = evaluate([quiet, { ...quiet, event: { source: 'windows', EventID: 1102 } }]);
  assert.equal(alert.fp, 1);
  assert.equal(alert.falsePositivesPer10000, 5000);
});

test('invalid fixtures fail before scoring with a safe input error', () => {
  for (const bad of [
    null, [], Array(501).fill(quiet), [null], [{ event: [] }], [{ ...quiet, label: 1 }],
    [{ ...quiet, event: {} }], [{ ...quiet, event: { message: 'x', timestamp: 'invalid' } }],
    [{ ...quiet, sequence: '' }], [{ ...quiet, sequence: 'missing-time' }],
    [{ ...quiet, techniques: 'T1110' }], [{ ...quiet, techniques: ['T0000'] }],
    [{ ...quiet, indicators: [{ type: 'ip', value: '999.0.0.0' }] }],
    [{ ...quiet, indicators: [{ type: 'domain', value: 'in.valid.' }] }],
    [{ ...quiet, indicators: [{ type: 'hash', value: 'x' }] }],
    [{ ...quiet, indicators: Array(101).fill({ type: 'ip', value: '192.0.2.1' }) }],
    [{ ...quiet, indicators: [{ type: 'ip', value: '192.0.2.1', note: 1 }] }],
  ]) assert.throws(() => evaluate(bad), EvaluationInputError);
});
