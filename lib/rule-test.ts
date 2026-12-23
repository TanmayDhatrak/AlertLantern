import type { SecurityEvent } from './types';
import { LEVELS, matchesCustom, type Draft } from './custom-rules';

// Replays past events against a rule before it is switched on. Decisions that people already made about the same
// events show whether the rule would have been useful. They say nothing about attacks that nobody recorded.
export type PastEvent = SecurityEvent & { id: string; alert_id: string | null; status: string | null; alert_title: string | null };
type Group = 'confirmed' | 'dismissed' | 'waiting' | 'new';
const groupOf = (e: PastEvent): Group => !e.alert_id ? 'new' : e.status === 'false_positive' ? 'dismissed' : e.status === 'open' ? 'waiting' : 'confirmed';
export const EXAMPLES = 20;

export class RuleTest {
  scanned = 0;
  readonly matches: PastEvent[] = [];
  constructor(private readonly rule: Draft) {}
  add(event: PastEvent) { this.scanned++; if (matchesCustom(event, this.rule)) this.matches.push(event); }

  report(days: number, truncated: boolean, oldest: string | null) {
    const count = (pick: (e: PastEvent) => string) => {
      const out = new Map<string, number>();
      for (const e of this.matches) { const key = pick(e); if (key) out.set(key, (out.get(key) ?? 0) + 1); }
      return [...out].map(([name, n]) => ({ name, count: n })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
    };
    const groups: Record<Group, number> = { confirmed: 0, dismissed: 0, waiting: 0, new: 0 };
    for (const e of this.matches) groups[groupOf(e)]++;
    const alerts = LEVELS[this.rule.level] >= 55, perDay = count(e => e.timestamp.slice(0, 10)).sort((a, b) => a.name.localeCompare(b.name));
    // New matches first: these are the ones nobody has looked at.
    const order: Group[] = ['new', 'dismissed', 'waiting', 'confirmed'];
    const examples = [...this.matches].sort((a, b) => order.indexOf(groupOf(a)) - order.indexOf(groupOf(b)) || b.timestamp.localeCompare(a.timestamp)).slice(0, EXAMPLES)
      .map(e => ({ id: e.id, alert_id: e.alert_id, timestamp: e.timestamp, host: e.host, user: e.user, text: (e.command || e.message).slice(0, 300), group: groupOf(e), alert: e.alert_title }));
    return { days, scanned: this.scanned, truncated, oldest, matches: this.matches.length, groups, alerts, busiest: Math.max(0, ...perDay.map(d => d.count)), per_day: perDay,
      hosts: count(e => e.host).slice(0, 5), users: count(e => e.user).slice(0, 5), examples, advice: this.advice(groups, alerts, perDay) };
  }

  private advice(groups: Record<Group, number>, alerts: boolean, perDay: { count: number }[]): string {
    const n = this.matches.length, busiest = Math.max(0, ...perDay.map(d => d.count));
    if (!this.scanned) return 'No past events of this kind are stored for this period, so the test says nothing yet.';
    if (!n) return 'Nothing matched. The rule may be right for something that has not happened, or a value may be misspelled. Try it on an event that it should catch.';
    if (groups.dismissed > groups.confirmed && groups.dismissed) return `${groups.dismissed} of ${n} matches were already marked as false alarms. Add a line under “Except” for the normal cases.`;
    if (alerts && busiest > 20) return `On the busiest day this rule would have raised ${busiest} alerts. Make it narrower, or choose “Low” so that it only adds a note.`;
    if (groups.new) return `${groups.new === 1 ? 'One match has' : groups.new + ' matches have'} no alert so far. Open the examples: if they show normal work, the rule is too wide.`;
    return 'Every match already has an alert. The rule would add a second reason, but catch nothing new.';
  }
}
