// Drawer navigation history. Pure functions so the rules can be tested without a browser.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Entry = { kind: string; data: Record<string, any> };
export const HISTORY_LIMIT = 8;

/**
 * Open `next` on top of the history. Reopening an item already in the history returns to it,
 * so following a cycle of related alerts never grows the stack. The oldest entries drop past the limit.
 */
export function pushEntry<T extends Entry>(stack: T[], next: T, limit = HISTORY_LIMIT): T[] {
  if (!stack.length) return stack;
  const existing = stack.findIndex(e => e.kind === next.kind && e.data.id === next.data.id);
  if (existing >= 0) return [...stack.slice(0, existing), next];
  return [...stack, next].slice(-limit);
}

/** Return to an earlier entry. Out-of-range positions leave the history unchanged. */
export function jumpTo<T extends Entry>(stack: T[], index: number): T[] {
  return Number.isInteger(index) && index >= 0 && index < stack.length ? stack.slice(0, index + 1) : stack;
}

export function entryLabel(entry: Entry) {
  const text = String(entry.data.title || entry.data.message || entry.data.id);
  return entry.kind + ': ' + (text.length > 48 ? text.slice(0, 47) + '…' : text);
}
