import { sqliteTable, text, integer, index, primaryKey, uniqueIndex } from "drizzle-orm/sqlite-core";

export const events = sqliteTable("events", {
  id: text("id").primaryKey(), owner: text("owner").notNull(),
  receivedAt: text("received_at").notNull(), timestamp: text("timestamp").notNull(),
  source: text("source").notNull(), host: text("host").notNull(), user: text("user").notNull(),
  action: text("action").notNull(), outcome: text("outcome").notNull(),
  srcIp: text("src_ip").notNull(), dstIp: text("dst_ip").notNull(),
  process: text("process").notNull(), command: text("command").notNull(),
  // Process starts only. Empty when the log does not name the parent program.
  parent: text("parent").notNull().default(""), processId: text("process_id").notNull().default(""), parentId: text("parent_id").notNull().default(""),
  // Country of a sign-in, when the log names it. Queried name of a DNS record, or sender domain of an email.
  country: text("country").notNull().default(""), domain: text("domain").notNull().default(""),
  message: text("message").notNull(), raw: text("raw").notNull(),
  sample: integer("sample").notNull().default(0), risk: integer("risk").notNull(),
  severity: text("severity").notNull(), techniques: text("techniques").notNull(),
  evidence: text("evidence").notNull(), idempotency: text("idempotency"),
}, t => [index("events_owner_time").on(t.owner,t.timestamp), uniqueIndex("events_idempotency").on(t.owner,t.idempotency), index("events_owner_process").on(t.owner,t.processId)]);

export const alerts = sqliteTable("alerts", {
  id: text("id").primaryKey(), owner: text("owner").notNull(),
  eventId: text("event_id").notNull(), createdAt: text("created_at").notNull(),
  title: text("title").notNull(), severity: text("severity").notNull(),
  risk: integer("risk").notNull(), status: text("status").notNull().default("open"),
  evidence: text("evidence").notNull(), techniques: text("techniques").notNull(),
  summary: text("summary").notNull(), caseId: text("case_id"),
}, t => [index("alerts_owner_created").on(t.owner,t.createdAt),uniqueIndex("alerts_event").on(t.owner,t.eventId)]);

export const cases = sqliteTable("cases", {
  id: text("id").primaryKey(), owner: text("owner").notNull(), title: text("title").notNull(),
  status: text("status").notNull().default("open"), severity: text("severity").notNull(),
  description: text("description").notNull(), notes: text("notes").notNull().default("[]"),
  tasks: text("tasks").notNull().default("[]"), sample: integer("sample"),
  createdAt: text("created_at").notNull(), updatedAt: text("updated_at").notNull(),
}, t => [index("cases_owner").on(t.owner)]);

export const audit = sqliteTable("audit", {
  id: text("id").primaryKey(), owner: text("owner").notNull(),
  timestamp: text("timestamp").notNull(), action: text("action").notNull(), detail: text("detail").notNull(),
  actor: text("actor"), signature: text("signature"),
}, t => [index("audit_owner_time").on(t.owner,t.timestamp)]);

export const indicators = sqliteTable("indicators", {
  id: text("id").primaryKey(), owner: text("owner").notNull(), value: text("value").notNull(),
  type: text("type").notNull(), note: text("note").notNull(), createdAt: text("created_at").notNull(),
  // Attribution and lifetime. Null source means a manual entry; null expiry never expires.
  source: text("source"), expiresAt: text("expires_at"), updatedAt: text("updated_at"),
}, t => [uniqueIndex("indicator_owner_value").on(t.owner,t.value)]);

// Detection rules that people wrote in the workspace. A rule stays off until its current version has been tested.
export const customRules = sqliteTable("custom_rules", {
  id: text("id").primaryKey(), owner: text("owner").notNull(), title: text("title").notNull(),
  definition: text("definition").notNull(), enabled: integer("enabled").notNull().default(0),
  createdAt: text("created_at").notNull(), updatedAt: text("updated_at").notNull(),
  testedAt: text("tested_at"), result: text("result"),
}, t => [index("custom_rules_owner").on(t.owner)]);

// Automatic feed downloads, one row per workspace and source once an owner has used the switch. No row means off.
// Backups leave it out, so a restored workspace starts with downloads off.
export const feedSchedules = sqliteTable("feed_schedules", {
  owner: text("owner").notNull(), source: text("source").notNull(),
  enabled: integer("enabled").notNull().default(0), nextAt: text("next_at").notNull(),
  attemptedAt: text("attempted_at"), succeededAt: text("succeeded_at"),
  failures: integer("failures").notNull().default(0), error: text("error"),
}, t => [primaryKey({ columns: [t.owner,t.source] })]);

export const tokens = sqliteTable("api_tokens", {
  id: text("id").primaryKey(), owner: text("owner").notNull(), name: text("name").notNull(),
  hash: text("hash").notNull(), createdAt: text("created_at").notNull(),
  lastUsed: text("last_used"), revoked: integer("revoked").notNull().default(0),
}, t => [uniqueIndex("tokens_hash").on(t.hash)]);

export const benchmarks = sqliteTable("benchmarks", {
  id: text("id").primaryKey(), owner: text("owner").notNull(),
  timestamp: text("timestamp").notNull(), dataset: text("dataset").notNull(), result: text("result").notNull(),
});

// Hourly event counts per host for the volume baseline: one row per UTC day with a column per hour.
// Derived from intake, so backups leave it out.
const hour = (h: number) => integer("h" + h).notNull().default(0);
export const hostDays = sqliteTable("host_days", {
  owner: text("owner").notNull(), sample: integer("sample").notNull(), host: text("host").notNull(), day: text("day").notNull(),
  h0: hour(0), h1: hour(1), h2: hour(2), h3: hour(3), h4: hour(4), h5: hour(5), h6: hour(6), h7: hour(7),
  h8: hour(8), h9: hour(9), h10: hour(10), h11: hour(11), h12: hour(12), h13: hour(13), h14: hour(14), h15: hour(15),
  h16: hour(16), h17: hour(17), h18: hour(18), h19: hour(19), h20: hour(20), h21: hour(21), h22: hour(22), h23: hour(23),
}, t => [primaryKey({ columns: [t.owner,t.sample,t.host,t.day] })]);

export const requestWindows = sqliteTable("request_windows", {
  bucket: text("bucket").primaryKey(), minute: integer("minute").notNull(), hits: integer("hits").notNull(),
});
