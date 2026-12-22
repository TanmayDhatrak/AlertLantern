export type Point = { x: number; y: number };

// Positions use the map's 0 to 100 scale. A numbered button is about 5 units from centre to edge.
const CLEAR = 6;
const BENDS = [0, 14, -14, 22, -22, 30, -30];

/** Distance from the drawn line to the nearest of the given points. */
export function clearance(a: Point, b: Point, bend: number, others: Point[]) {
  const length = Math.hypot(b.x - a.x, b.y - a.y) || 1;
  const control = { x: (a.x + b.x) / 2 - (b.y - a.y) / length * bend, y: (a.y + b.y) / 2 + (b.x - a.x) / length * bend };
  let nearest = Infinity;
  for (let step = 1; step < 40; step++) {
    const t = step / 40, u = 1 - t;
    const x = u * u * a.x + 2 * u * t * control.x + t * t * b.x, y = u * u * a.y + 2 * u * t * control.y + t * t * b.y;
    for (const p of others) nearest = Math.min(nearest, Math.hypot(p.x - x, p.y - y));
  }
  return { control, nearest };
}

/**
 * An SVG path between two alerts. A straight line that would run under another alert hides that alert's own
 * links and suggests a connection that does not exist, so it curves around instead.
 */
export function edgePath(a: Point, b: Point, others: Point[]) {
  let best = { bend: 0, ...clearance(a, b, 0, others) };
  for (const bend of BENDS) {
    if (best.nearest >= CLEAR) break;
    const next = clearance(a, b, bend, others);
    if (next.nearest > best.nearest) best = { bend, ...next };
  }
  const n = (value: number) => Number(value.toFixed(2));
  const end = `${n(b.x)} ${n(b.y)}`;
  return `M${n(a.x)} ${n(a.y)}` + (best.bend ? `Q${n(best.control.x)} ${n(best.control.y)} ${end}` : `L${end}`);
}
