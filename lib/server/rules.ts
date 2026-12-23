import catalog from '@/data/mitre-catalog.json';
import { MAX_RULES, parseRule, readsOriginal, RuleInputError, type Draft, type SavedRule } from '../custom-rules';
import { RuleTest, type PastEvent } from '../rule-test';
import { rules as builtIn } from '../rules';
import { signalTitles } from '../investigator';
import { redactString } from '../engine';
import { APIError, id, json, now, row, rows, sql, write, type Row, type Session } from './core';
import { assertChanged, atomic } from './cases';

export const TEST_DAYS = 30;
const TEST_ROWS = 5000, PAGE = 500;
const techniques = new Set(catalog.techniques.map(t => t.id)), taken = new Set(signalTitles.map(t => t.toLowerCase()));

function check(input: unknown): Draft {
  try {
    const rule = parseRule(input, technique => techniques.has(technique));
    // The review steps of a built-in check belong to its title.
    if (taken.has(rule.title.toLowerCase())) throw new RuleInputError('A built-in check already has this name. Choose another one.');
    return rule;
  } catch (e) {
    if (e instanceof RuleInputError) throw new APIError(400, e.message);
    throw e;
  }
}
/** A stored rule that this version cannot read is skipped, never guessed at. */
function stored(r: Row): SavedRule | null {
  try { return { ...parseRule(JSON.parse(r.definition)), id: r.id }; } catch { return null; }
}
export async function activeRules(owner: string): Promise<SavedRule[]> {
  return (await rows('SELECT id,definition FROM custom_rules WHERE owner=? AND enabled=1 ORDER BY created_at,id LIMIT ?', owner, MAX_RULES)).map(stored).filter(r => r !== null);
}
export async function listRules(owner: string) {
  const found = await rows('SELECT * FROM custom_rules WHERE owner=? ORDER BY updated_at DESC,id LIMIT ?', owner, MAX_RULES);
  return { limit: MAX_RULES, built_in: builtIn.length, rules: found.map(r => ({ id: r.id, title: r.title, rule: stored(r), enabled: !!r.enabled, created_at: r.created_at, updated_at: r.updated_at,
    tested_at: r.tested_at, result: r.result ? JSON.parse(r.result) : null })) };
}
const one = async (owner: string, ruleId: string) => {
  const r = await row('SELECT * FROM custom_rules WHERE owner=? AND id=?', owner, ruleId);
  if (!r) throw new APIError(404, 'Rule not found.');
  return r;
};

export async function createRule(s: Session, b: Row) {
  const rule = check(b.rule), key = id(), stamp = now();
  // The limit is part of the insert, so two people saving at once cannot pass it together.
  await atomic(s, 'rule.created', key + ' ' + redactString(rule.title), [sql('INSERT INTO custom_rules (id,owner,title,definition,enabled,created_at,updated_at) SELECT ?,?,?,?,0,?,? WHERE (SELECT count(*) FROM custom_rules WHERE owner=?)<?',
    key, s.owner, rule.title, JSON.stringify(rule), stamp, stamp, s.owner, MAX_RULES), assertChanged()], `A workspace can hold ${MAX_RULES} rules. Delete one you no longer need.`);
  return json({ id: key, updated_at: stamp }, 201);
}

export async function updateRule(s: Session, ruleId: string, b: Row) {
  const old = await one(s.owner, ruleId);
  if (typeof b.updated_at === 'string' && b.updated_at !== old.updated_at) throw new APIError(409, 'Someone else changed this rule. Reload it first.');
  const stamp = new Date(Math.max(Date.now(), Date.parse(old.updated_at) + 1)).toISOString();
  if (b.rule !== undefined) {
    // A changed rule is a new rule: it goes off and needs its own test.
    const rule = check(b.rule);
    await atomic(s, 'rule.changed', ruleId + ' ' + redactString(rule.title), [sql('UPDATE custom_rules SET title=?,definition=?,enabled=0,updated_at=?,tested_at=NULL,result=NULL WHERE id=? AND owner=? AND updated_at=?',
      rule.title, JSON.stringify(rule), stamp, ruleId, s.owner, old.updated_at), assertChanged()]);
  } else {
    if (typeof b.enabled !== 'boolean') throw new APIError(400, 'Choose whether the rule is on or off.');
    if (b.enabled && !stored(old)) throw new APIError(409, 'This version cannot read the rule. Open it, correct it and save it again.');
    if (b.enabled && !old.tested_at) throw new APIError(409, 'Test this version of the rule on past events before you turn it on.');
    await atomic(s, b.enabled ? 'rule.on' : 'rule.off', ruleId + ' ' + redactString(old.title), [sql('UPDATE custom_rules SET enabled=?,updated_at=? WHERE id=? AND owner=? AND updated_at=?', b.enabled ? 1 : 0, stamp, ruleId, s.owner, old.updated_at), assertChanged()]);
  }
  return json({ ok: true, updated_at: stamp });
}
export async function deleteRule(s: Session, ruleId: string) {
  const old = await one(s.owner, ruleId);
  await write(s, 'rule.deleted', ruleId + ' ' + redactString(old.title), [sql('DELETE FROM custom_rules WHERE id=? AND owner=?', ruleId, s.owner)]);
}

/** Runs a draft or a saved rule over past events. Only the test of a saved rule is recorded, and it allows turning the rule on. */
export async function testRule(s: Session, b: Row) {
  const { owner } = s, days = b.days === undefined ? TEST_DAYS : b.days;
  if (!Number.isInteger(days) || days < 1 || days > TEST_DAYS) throw new APIError(400, `Choose between 1 and ${TEST_DAYS} days.`);
  if (b.scope !== undefined && !['all', 'live', 'sample'].includes(b.scope)) throw new APIError(400, 'Choose all, live or sample data.');
  const saved = typeof b.id === 'string' ? await one(owner, b.id) : null, rule = saved ? stored(saved) : check(b.rule);
  if (!rule) throw new APIError(409, 'This version cannot read the rule. Open it, correct it and save it again.');
  const test = new RuleTest(rule), from = new Date(Date.now() - days * 86_400_000).toISOString(), original = readsOriginal(rule);
  let where = 'e.owner=? AND e.timestamp>=?', oldest: Row | undefined;
  const args: unknown[] = [owner, from];
  if (b.scope === 'live' || b.scope === 'sample') where += ' AND e.sample=' + Number(b.scope === 'sample');
  if (rule.source) { where += ' AND e.source=?'; args.push(rule.source); }
  if (rule.action) { where += ' AND e.action=?'; args.push(rule.action); }
  let more = true;
  // Small pages keep the memory use low, because original records can be large.
  while (more && test.scanned < TEST_ROWS) {
    const page = await rows('SELECT e.id,e.timestamp,e.source,e.host,e.user,e.action,e.outcome,e.src_ip,e.dst_ip,e.process,e.command,e.parent,e.country,e.domain,e.message,e.sample' + (original ? ',e.raw' : '') +
      ',a.id AS alert_id,a.status,a.title AS alert_title FROM events e LEFT JOIN alerts a ON a.owner=e.owner AND a.event_id=e.id WHERE ' + where + (oldest ? ' AND (e.timestamp<? OR (e.timestamp=? AND e.id<?))' : '') +
      ' ORDER BY e.timestamp DESC,e.id DESC LIMIT ' + PAGE, ...args, ...(oldest ? [oldest.timestamp, oldest.timestamp, oldest.id] : []));
    for (const r of page) test.add({ ...r, raw: original ? JSON.parse(r.raw) : {}, sample: !!r.sample } as unknown as PastEvent);
    oldest = page.at(-1) ?? oldest;
    more = page.length === PAGE;
  }
  const report = test.report(days, more, oldest?.timestamp ?? null);
  if (!saved) return json({ ...report, saved: false });
  const { examples, hosts, users, per_day, ...summary } = report;
  void examples; void hosts; void users; void per_day;
  const stamp = now();
  // The test belongs to this version only. A change made meanwhile must not count as tested.
  await atomic(s, 'rule.tested', `${saved.id} ${report.matches} of ${report.scanned} events matched`, [sql('UPDATE custom_rules SET tested_at=?,result=? WHERE id=? AND owner=? AND definition=? AND updated_at=?',
    stamp, JSON.stringify(summary), saved.id, owner, saved.definition, saved.updated_at), assertChanged()]);
  return json({ ...report, saved: true, tested_at: stamp });
}
