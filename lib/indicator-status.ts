// Indicator lifecycle as shown to analysts. Pure; the same rule decides matching in ingest
// (an indicator matches while expires_at is empty or in the future).
export type IndicatorStatus = 'active' | 'expired' | 'retired';
type Indicator = { expires_at?: unknown; updated_at?: unknown };

/**
 * A refresh retires a missing entry by setting expires_at and updated_at to the same refresh time.
 * A scheduled expiry is always at least a day after the entry was written, so the two never match.
 */
export function indicatorStatus(row: Indicator, now: string): IndicatorStatus {
  const expires = typeof row.expires_at === 'string' ? row.expires_at : '';
  if (!expires || expires > now) return 'active';
  return row.updated_at === expires ? 'retired' : 'expired';
}

export function withStatus<T extends Indicator>(rows: T[], now: string): (T & { status: IndicatorStatus })[] {
  return rows.map(row => ({ ...row, status: indicatorStatus(row, now) }));
}
