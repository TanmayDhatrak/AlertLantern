import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { configurations, run } from './evaluate-offline.mjs';

// Synthetic fixtures in a temporary directory outside the repository.
const at = (day, hour) => new Date(Date.UTC(2026, 2, 2 + day, hour)).toISOString();
const event = (timestamp, extra = {}) => ({ timestamp, source: 'windows', action: 'process', host: 'lab-host-01',
  user: 'analyst', process: 'notepad.exe', message: 'synthetic', ...extra });
const fixtures = [
  ...Array.from({ length: 25 }, (_, i) => ({ sequence: 'lab', warmup: true, event: event(at(i % 5, 9 + (i % 3))) })),
  { sequence: 'lab', label: true, family: 'execution', event: event(at(7, 3), { process: 'powershell.exe', command: 'powershell.exe -enc AAAA' }) },
  { sequence: 'lab', label: false, event: event(at(7, 10)) },
];
function workspace(t, lines = fixtures.map(f => JSON.stringify(f)).join('\n') + '\n') {
  const dir = mkdtempSync(join(tmpdir(), 'opensoc-eval-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const input = join(dir, 'fixtures.jsonl');
  writeFileSync(input, lines);
  return { dir, input, out: join(dir, 'run') };
}

test('ablation runs every component off in turn, then rules only', () => {
  const runs = configurations(['rules', 'ml', 'chain'], true);
  assert.deepEqual(runs.map(r => r.name), ['all components', 'without rules', 'without ml', 'without chain', 'rules only']);
  assert.deepEqual(runs.at(-1).disable, ['ml', 'chain']);
  assert.equal(configurations(['rules'], false).length, 1);
});

test('a run writes aggregate results and a manifest that identifies the input and code', async t => {
  const { input, out } = workspace(t);
  const summary = await run([input, '--out', out, '--dataset', 'Synthetic runner check', '--resamples', '200', '--ablate']);
  const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8'));
  const results = JSON.parse(readFileSync(join(out, 'results.json'), 'utf8'));
  assert.equal(manifest.dataset.sha256, createHash('sha256').update(readFileSync(input)).digest('hex'));
  assert.deepEqual([manifest.dataset.fixtures, manifest.dataset.scored, manifest.dataset.warmup], [27, 2, 25]);
  assert.equal(manifest.options.pipeline, 'full');
  assert.match(manifest.code.digests['lib/rules.ts'], /^[a-f0-9]{64}$/);
  assert.deepEqual(manifest.review, { labelMethod: null, reviewers: null, partitionRule: null, licence: null });
  assert.equal(results.runs, 16);
  assert.equal(results.ablation.find(a => a.configuration === 'without rules').recallChange, -1);
  assert.equal(results.primary.intervals.bootstrap.resamples, 200);
  assert.deepEqual(results.primary.rows, [], 'per-event rows are omitted by default');
  assert.equal(summary.primary.tp, 1);
  assert.doesNotMatch(JSON.stringify(results), /powershell\.exe -enc|lab-host-01|analyst/, 'no raw event text in aggregates');
});

test('the runner refuses repository paths, never overwrites results and never echoes bad input', async t => {
  const { input, out } = workspace(t);
  const repo = fileURLToPath(new URL('..', import.meta.url));
  await assert.rejects(run([join(repo, 'package.json'), '--out', out]), /fixture file must be outside the repository/);
  await assert.rejects(run([input, '--out', join(repo, 'evaluation-output')]), /output directory must be outside the repository/);
  assert.equal(existsSync(join(repo, 'evaluation-output')), false);
  await run([input, '--out', out, '--resamples', '0']);
  await assert.rejects(run([input, '--out', out, '--resamples', '0']), /EEXIST/);
  const bad = workspace(t, JSON.stringify(fixtures[25]) + '\n{"secret-looking": "SYNTHETIC_PRIVATE_VALUE"\n');
  await assert.rejects(run([bad.input, '--out', bad.out]), error => error.message === 'Line 2 is not valid JSON.');
  const invalid = workspace(t, JSON.stringify({ label: 'yes', event: { message: 'SYNTHETIC_PRIVATE_VALUE' } }) + '\n');
  await assert.rejects(run([invalid.input, '--out', invalid.out]), error =>
    /Invalid label at fixture index 0/.test(error.message) && !error.message.includes('SYNTHETIC'));
  await assert.rejects(run([input, '--out', out, '--pipeline', 'other']), /Usage|evaluate-offline/);
});
