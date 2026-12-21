import { sqliteTable, text, integer, index, uniqueIndex } from "drizzle-orm/sqlite-core";

export const events = sqliteTable("events", {
  id: text("id").primaryKey(), owner: text("owner").notNull(),
  receivedAt: text("received_at").notNull(), timestamp: text("timestamp").notNull(),
  source: text("source").notNull(), host: text("host").notNull(), user: text("user").notNull(),
  action: text("action").notNull(), outcome: text("outcome").notNull(),
  srcIp: text("src_ip").notNull(), dstIp: text("dst_ip").notNull(),
  process: text("process").notNull(), command: text("command").notNull(),
  message: text("message").notNull(), raw: text("raw").notNull(),
  sample: integer("sample").notNull().default(0), risk: integer("risk").notNull(),
  severity: text("severity").notNull(), techniques: text("techniques").notNull(),
  evidence: text("evidence").notNull(), idempotency: text("idempotency"),
}, t => [index("events_owner_time").on(t.owner,t.timestamp), uniqueIndex("events_idempotency").on(t.owner,t.idempotency)]);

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

export const tokens = sqliteTable("api_tokens", {
  id: text("id").primaryKey(), owner: text("owner").notNull(), name: text("name").notNull(),
  hash: text("hash").notNull(), createdAt: text("created_at").notNull(),
  lastUsed: text("last_used"), revoked: integer("revoked").notNull().default(0),
}, t => [uniqueIndex("tokens_hash").on(t.hash)]);

export const benchmarks = sqliteTable("benchmarks", {
  id: text("id").primaryKey(), owner: text("owner").notNull(),
  timestamp: text("timestamp").notNull(), dataset: text("dataset").notNull(), result: text("result").notNull(),
});

export const requestWindows = sqliteTable("request_windows", {
  bucket: text("bucket").primaryKey(), minute: integer("minute").notNull(), hits: integer("hits").notNull(),
});
