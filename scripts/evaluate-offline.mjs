// Offline evaluation runner. Reads a local JSON Lines fixture file, scores it with the repository's
// detection pipeline and writes aggregate results plus a run manifest. It makes no network requests
// and never writes per-event results unless --rows is given.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { createReadStream } from 'node:fs';
import { lstat, mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { availableParallelism, cpus, platform, release } from 'node:os';
import { dirname, join, relative, resolve, isAbsolute } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const source = join(root, 'lib', 'evaluation.ts');
const usage = 'node scripts/evaluate-offline.mjs fixtures.jsonl --out <directory outside the repository> ' +
  '[--dataset <name>] [--pipeline full|window] [--ablate] [--resamples 2000] [--seed 20261220] [--rows]';
export const MAX_FIXTURES = 200_000;
const MAX_LINE = 1024 * 1024;

const inside = (parent, child) => { const r = relative(parent, child); return !r || (!r.startsWith('..') && !isAbsolute(r)); };

/** Resolve a path, following existing parents, and refuse anything inside the repository. */
async function outside(path, label) {
  let probe = resolve(path), suffix = [];
  for (;;) {
    try { probe = await realpath(probe); break; }
    catch { suffix.unshift(probe.split(/[\\/]/).pop()); const up = dirname(probe); if (up === probe) break; probe = up; }
  }
  const full = join(probe, ...suffix);
  if (inside(await realpath(root), full)) throw new Error(label + ' must be outside the repository.');
  return full;
}

export async function readFixtures(path) {
  const info = await lstat(path);
  if (!info.isFile()) throw new Error('The fixture path must be a regular file.');
  const hash = createHash('sha256'), fixtures = [];
  let lines = 0;
  const stream = createReadStream(path);
  stream.on('data', chunk => hash.update(chunk));
  const reader = createInterface({ input: stream, crlfDelay: Infinity });
  for await (const raw of reader) {
    lines++;
    const line = raw.trim();
    if (!line) continue;
    if (line.length > MAX_LINE) throw new Error('Line ' + lines + ' exceeds 1 MiB.');
    if (fixtures.length >= MAX_FIXTURES) throw new Error('Use at most ' + MAX_FIXTURES.toLocaleString('en-US') + ' fixtures per run.');
    // Report only the line number, never the content, so errors cannot echo raw records.
    try { fixtures.push(JSON.parse(line)); } catch { throw new Error('Line ' + lines + ' is not valid JSON.'); }
  }
  return { fixtures, sha256: hash.digest('hex'), bytes: info.size, lines };
}

async function digest(file) {
  return createHash('sha256').update(await readFile(join(root, file))).digest('hex');
}
function git(...args) {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', windowsHide: true });
  return r.status === 0 ? r.stdout.trim() : null;
}

export async function loadEvaluator() {
  const { outputFiles } = await build({ entryPoints: [source], platform: 'node', format: 'esm', bundle: true, write: false,
    loader: { '.json': 'json' } });
  return import('data:text/javascript;base64,' + Buffer.from(outputFiles[0].contents).toString('base64'));
}

/** Configurations for one run: the primary result, then optionally each component off and rules only. */
export function configurations(components, ablate) {
  const runs = [{ name: 'all components', disable: [] }];
  if (ablate) {
    for (const c of components) runs.push({ name: 'without ' + c, disable: [c] });
    runs.push({ name: 'rules only', disable: components.filter(c => c !== 'rules') });
  }
  return runs;
}

export async function run(argv = process.argv.slice(2)) {
  const { positionals, values } = parseArgs({ args: argv, allowPositionals: true, options: {
    out: { type: 'string' }, dataset: { type: 'string' }, pipeline: { type: 'string', default: 'full' },
    ablate: { type: 'boolean' }, resamples: { type: 'string', default: '2000' }, seed: { type: 'string', default: '20261220' },
    rows: { type: 'boolean' }, help: { type: 'boolean' },
  } });
  if (values.help) { console.log(usage); return null; }
  if (positionals.length !== 1 || !values.out || !['full', 'window'].includes(values.pipeline)) throw new Error(usage);
  const resamples = Number(values.resamples), seed = Number(values.seed);
  if (!Number.isInteger(resamples) || resamples < 0 || resamples > 10000 || !Number.isInteger(seed) || seed < 0)
    throw new Error('Resamples must be 0–10000 and the seed a non-negative integer.');
  const input = await outside(positionals[0], 'The fixture file');
  const out = await outside(values.out, 'The output directory');

  const data = await readFixtures(input);
  const { evaluate, EvaluationInputError, COMPONENTS } = await loadEvaluator();
  const results = [];
  for (const config of configurations([...COMPONENTS], values.ablate)) {
    try {
      const result = evaluate(data.fixtures, { pipeline: values.pipeline, disable: config.disable, resamples, seed, rows: !!values.rows }, MAX_FIXTURES);
      results.push({ configuration: config.name, disabled: config.disable, result });
    } catch (error) {
      if (error instanceof EvaluationInputError) throw new Error(error.message);
      throw error;
    }
  }
  const primary = results[0].result;
  const ablation = results.slice(1).map(({ configuration, result }) => ({ configuration,
    recall: result.recall, falsePositivesPer10000: result.falsePositivesPer10000,
    recallChange: result.recall === null || primary.recall === null ? null : result.recall - primary.recall,
    falsePositivesChange: result.falsePositivesPer10000 === null || primary.falsePositivesPer10000 === null ? null
      : result.falsePositivesPer10000 - primary.falsePositivesPer10000 }));

  const models = {};
  for (const file of ['lib/rules.ts', 'data/baseline-model.json', 'data/flow-model.json', 'data/mitre-catalog.json'])
    models[file] = await digest(file);
  const manifest = {
    format: 'opensoc-evaluation-manifest-v1', created_at: new Date().toISOString(),
    dataset: { name: values.dataset || null, sha256: data.sha256, bytes: data.bytes, lines: data.lines,
      fixtures: data.fixtures.length, scored: primary.total, warmup: primary.warmupRows },
    code: { commit: git('rev-parse', 'HEAD'), uncommittedChanges: !!git('status', '--porcelain', '--', 'lib', 'data'), digests: models },
    options: { pipeline: values.pipeline, resamples, seed, ablate: !!values.ablate, alertThreshold: 55 },
    environment: { node: process.version, platform: platform(), release: release(), cpu: cpus()[0]?.model || null,
      cores: availableParallelism() },
    // Fill in by hand. The runner cannot know these.
    review: { labelMethod: null, reviewers: null, partitionRule: null, licence: null },
  };
  await mkdir(out, { recursive: true });
  await writeFile(join(out, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', { flag: 'wx' });
  await writeFile(join(out, 'results.json'), JSON.stringify({ primary, ablation, runs: results.length }, null, 2) + '\n', { flag: 'wx' });
  return { manifest, primary, ablation };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  run().then(summary => {
    if (!summary) return;
    const p = summary.primary, pct = v => v === null ? 'undefined' : (v * 100).toFixed(2) + '%';
    console.log('Scored ' + p.total + ' events (' + p.warmupRows + ' warm-up). Precision ' + pct(p.precision) +
      ', recall ' + pct(p.recall) + ', false alarms per 10,000 benign ' + (p.falsePositivesPer10000 ?? 'undefined') + '.');
    console.log('Wrote manifest.json and results.json. Engine-only results; not independent validation.');
  }).catch(error => {
    console.error(error instanceof Error ? error.message : 'Evaluation failed.');
    process.exitCode = 1;
  });
}
