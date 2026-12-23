import type { SecurityEvent } from "./types";
import { lineageFields } from "./process-tree";
import { onlineRecord } from "./online-logs";

type Fields = Record<string, unknown>;

// ECS and Zeek can represent the same field as a dotted key or nested object.
export function fieldValue(row: Fields, ...keys: string[]): string {
  for (const key of keys) {
    let value: unknown = row;
    const path = Object.hasOwn(row, key) ? [key] : key.split(".");
    for (const part of path) {
      if (!value || typeof value !== "object" || !Object.hasOwn(value, part)) {
        value = undefined;
        break;
      }
      value = (value as Fields)[part];
    }
    if (Array.isArray(value)) value = value[0];
    if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") continue;
    const result = String(value).slice(0, 12000).trim();
    if (result) return result;
  }
  return "";
}

export function eventCode(row: Fields) {
  return fieldValue(row, "event_id", "EventID", "EventId", "winlog.event_id", "event.code", "Event.System.EventID");
}

// Prefer normalized fields for rules. Only consult raw paths for fields not represented there.
export function ruleField(event: SecurityEvent, key: string): string {
  if (Object.hasOwn(event, key)) return fieldValue(event, key);
  if (key === "event_id") return eventCode(event.raw);
  if (key === "provider") return fieldValue(event.raw, "provider", "ProviderName", "winlog.provider_name", "event.provider", "Event.System.Provider.Name");
  return fieldValue(event.raw, key, "winlog.event_data." + key, "Event.EventData." + key);
}

function readTime(value: string) {
  if (!value) return new Date().toISOString();
  // Unix seconds (including Zeek fractional values) or millisecond epochs.
  const ms = /^\d{10}(?:\.\d+)?$/.test(value) ? Number(value) * 1000 :
    /^\d{13}$/.test(value) ? Number(value) : Date.parse(value);
  if (!Number.isFinite(ms)) throw new Error("Event timestamp must be a valid date.");
  return new Date(ms).toISOString();
}

const actionAliases: Record<string, string> = {
  process_creation: "process", auth: "authentication", login: "authentication",
  network_connection: "network", connection: "network",
};

export function eventFields(clean: Fields, sample: boolean): SecurityEvent {
  const get = (...keys: string[]) => fieldValue(clean, ...keys);
  const online = onlineRecord(clean);
  const win = (name: string) => get(name, "winlog.event_data." + name, "Event.EventData." + name);
  const code = eventCode(clean);
  const process = get("process", "process.executable", "process.name", "process_name") || win("Image") || win("NewProcessName");
  const command = get("command", "command_line", "process.command_line") || win("CommandLine");
  const eve = get("event_type");
  const zeek = get("_path") || (get("id.orig_h") ? "conn" : "");
  const cloud = get("eventName");
  const login = cloud === "ConsoleLogin";
  const explicitSource = get("source", "product", "host.os.type", "host.os.family").toLowerCase();
  let message = get("message", "Message", "description", "alert.signature", "event.original");
  // Only infer SSH identities for conventional sshd messages, never arbitrary prose.
  const ssh = /(?:^|\s)sshd(?:\[\d+\])?:\s+(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:\/pam)?) for (?:invalid user )?(\S{1,200}) from ([\da-f:.]{3,45})(?=\s|$)/i.exec(message);
  const windows = get("winlog.channel", "EventID", "EventId", "winlog.event_id", "Event.System.EventID", "Computer")
    || ["4624", "4625", "4688", "1102", "7045", "4697", "4720", "4732", "4728", "4756"].includes(code);
  let source = online?.source || explicitSource || (cloud ? "cloud" : eve ? "suricata" : zeek ? "zeek" : windows ? "windows" : ssh ? "linux" : "custom");
  if (["winlogbeat", "sysmon", "windows-security", "microsoft-windows-sysmon"].includes(source)) source = "windows";
  if (["aws", "cloudtrail", "aws.cloudtrail"].includes(source)) source = "cloud";
  const actionField = get("action", "category", "event.category").toLowerCase();
  const auth = code === "4624" || code === "4625" || login || ssh;
  const inferredAction = auth ? "authentication" :
    eve || zeek || source === "unsw-nb15" ? "network" : cloud ? "cloud" :
    process || command || code === "1" || code === "4688" ? "process" : "log";
  // These records often use "action" or "category" for something else, such as what the mail gateway did.
  const action = online?.action || (Object.hasOwn(actionAliases, actionField) ? actionAliases[actionField] : actionField || inferredAction);
  let outcome = online?.outcome || get("outcome", "event.outcome", "responseElements.ConsoleLogin", "status");
  // Native errors and Windows event IDs are more specific than a generic status field.
  if (cloud && get("errorCode")) outcome = "failure";
  if (source === "windows" && (code === "4624" || code === "4625")) outcome = code === "4624" ? "success" : "failure";
  if (!outcome) outcome = code === "4625" || get("errorCode") ? "failure" :
    code === "4624" ? "success" : ssh?.[1] || (eve === "alert" ? "alert" : "unknown");
  if (/^(?:fail|failed|failure|denied|rejected|error)$/i.test(outcome)) outcome = "failure";
  if (/^(?:succeeded|successful|success|accepted)$/i.test(outcome)) outcome = "success";

  if (code === "1102") message = "event id 1102 " + message;
  if (online?.message && !message) message = online.message;
  if (!message && cloud) message = [get("eventSource"), cloud, get("errorCode")].filter(Boolean).join(" ");
  if (!message && source === "unsw-nb15" && get("dur") && get("spkts") && get("dpkts")) message = "Network flow";
  if (!message && (eve || zeek)) message = [eve || zeek, get("query", "dns.rrname", "http.hostname", "service"), get("conn_state")].filter(Boolean).join(" ");
  if (!message && !command && !code && !process) throw new Error("Each event needs a message, recognized source record, command, process, or event_id.");

  const host = get("host", "host.name", "hostname", "Computer", "winlog.computer_name", "Event.System.Computer", "observer.name", "recipientAccountId") || online?.host || "";
  // The account requesting a Windows logon is not necessarily the account being authenticated.
  // Do not pool missing targets under a common service account such as SYSTEM.
  const user = get("user", "user.name", "username") || online?.user || win("TargetUserName") ||
    (auth ? "" : win("SubjectUserName")) || win("User") || get("userIdentity.userName", "userIdentity.arn") || ssh?.[2];
  const src = get("src_ip", "source_ip", "source.ip", "id.orig_h", "sourceIPAddress") || online?.src || win("IpAddress") || win("SourceIp") || ssh?.[3];
  const dst = get("dst_ip", "dest_ip", "destination_ip", "destination.ip", "id.resp_h") || win("DestinationIp");
  return {
    timestamp: readTime(get("timestamp", "@timestamp", "TimeCreated", "TimeCreated.SystemTime", "Event.System.TimeCreated.SystemTime", "eventTime", "ts")),
    source: source.slice(0, 80), host: (host || "unknown").slice(0, 200), user: (user || "unknown").slice(0, 200),
    action: action.slice(0, 80), outcome: outcome.toLowerCase().slice(0, 80),
    src_ip: (src || "").slice(0, 100), dst_ip: dst.slice(0, 100),
    process: process.slice(0, 2000), command, message: (message || action + ": " + (command || process || code)).slice(0, 12000),
    ...lineageFields(clean, action, code), country: online?.country ?? "", domain: (online?.domain ?? "").slice(0, 253),
    raw: clean, sample, idempotency: get("idempotency_key").slice(0, 200) || undefined,
  };
}
