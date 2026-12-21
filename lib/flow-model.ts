import type { Evidence, SecurityEvent } from './types';
import model from '../data/flow-model.json' with {type:'json'};

// The numeric export uses [feature, threshold, left, right] and [leaf contribution].
// No event fields outside this allowlist participate in prediction.
export function flowScore(raw: Record<string, unknown>): number | null {
  const features: number[] = [];
  for (const key of model.columns) {
    const v = raw[key];
    if (typeof v !== 'number' && (typeof v !== 'string' ||
        !/^(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(v.trim()))) return null;
    const x = Number(v);
    if (!Number.isFinite(x) || x < 0) return null;
    features.push(x);
  }
  let margin = model.intercept;
  for (const tree of model.trees) {
    let node = tree[0];
    while (node.length > 1) {
      const [feature, split, left, right] = node;
      node = tree[features[feature] <= split ? left : right];
    }
    margin += node[0];
  }
  return 1 / (1 + Math.exp(-(margin * model.slope + model.offset)));
}

export function flowSignal(event: SecurityEvent): Evidence | null {
  if (event.source !== 'unsw-nb15') return null;
  const score = flowScore(event.raw);
  if (score === null || score < model.threshold) return null;
  // Remain below the alert threshold of 55, including the three-point fusion bonus.
  return {engine: 'ml', score: 45, title: 'Network flow needs review',
    detail: 'UNSW-NB15 model score ' + score.toFixed(4) + '. Advisory only. Verify against independent evidence.'};
}
