import type { Evidence, Indicator, SecurityEvent } from "./types";
import { fieldValue } from "./event-fields";

const absent = new Set(["", "-", "?", "unknown", "none", "undefined", "null", "n/a", "0.0.0.0", "::", "::0", "::ffff:0.0.0.0"]);
export function identity(value: string) {
  const clean = value.trim();
  return absent.has(clean.toLowerCase()) ? "" : clean;
}

export function origin(value: string) {
  const ip = identity(value).toLowerCase().replace(/^::ffff:(?=\d+\.)/, "");
  if (ip.includes(":")) {
    if (ip.length > 45 || !/^[\da-f:.]+$/.test(ip)) return "";
    // Standard URL parsing validates IPv6 and canonicalizes equivalent spellings, entirely locally.
    try {
      const canonical = new URL("http://[" + ip + "]/").hostname.slice(1, -1);
      return identity(canonical);
    } catch {
      return "";
    }
  }
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split(".").every(octet => Number(octet) <= 255) ? ip : "";
}

export const WINDOW_MS = 10 * 60 * 1000;

export function contextSignals(event: SecurityEvent, recent: SecurityEvent[], flaggedProcess: boolean): Evidence[] {
  const auth = event.action === "authentication" && ["success", "failure"].includes(event.outcome);
  const host = identity(event.host), account = identity(event.user), ip = origin(event.src_ip);
  if (!host || (!account && !ip) || (!auth && !flaggedProcess)) return [];

  const at = Date.parse(event.timestamp);
  const signals: Evidence[] = [];
  const history = recent.filter(e => e !== event && (!e.id || e.id !== event.id)
    && e.sample === event.sample && e.host === host && e.action === "authentication"
    && e.timestamp <= event.timestamp && Date.parse(e.timestamp) >= at - WINDOW_MS);
  const failed = history.filter(e => e.outcome === "failure");
  const forAccount = account ? failed.filter(e => e.user === account) : [];
  if (auth) {
    const forOrigin = ip ? failed.filter(e => origin(e.src_ip) === ip) : [];
    // Do not sum overlapping groups or join unrelated accounts via an absent field.
    const failures = Math.max(forAccount.length, forOrigin.length) + Number(event.outcome === "failure");
    const grouping = forOrigin.length > forAccount.length ? "source IP" : "account";
    if (failures >= 5) {
      signals.push({
        engine: "correlation", title: event.outcome === "success" ? "Successful login after repeated failures" : "Repeated authentication failures",
        detail: failures + " failures within 10 minutes on the same host and " + grouping + ".",
        score: event.outcome === "success" ? 90 : 80, technique: "T1110",
      });
    } else if (failures >= 3) {
      signals.push({ engine: "anomaly", title: "Elevated authentication failure count", score: 40,
        detail: failures + " failures in 10 minutes by host and " + grouping + ". Fixed-count heuristic." });
    }
    if (ip && event.outcome === "failure" && account) {
      const accounts = new Set([account, ...forOrigin.map(e => identity(e.user)).filter(Boolean)]);
      if (accounts.size >= 5) {
        signals.push({ engine: "correlation", title: "Possible password spraying across accounts",
          detail: accounts.size + " distinct accounts with failures from a single IP on this host within 10 minutes. Check shared gateways.",
          score: 85, technique: "T1110.003" });
      }
    }
    if (account && ip && event.outcome === "success") {
      const previous = history.filter(e => e.user === account && e.outcome === "success" && e.timestamp < event.timestamp)
        .map(e => origin(e.src_ip)).filter(Boolean);
      const sources = new Set(previous);
      if (previous.length >= 5 && sources.size === 1 && !sources.has(ip)) {
        signals.push({ engine: "anomaly", title: "New sign-in origin after a stable recent pattern",
          detail: "The preceding " + previous.length + " successful sign-ins with known addresses for this host and account used a single, different IP in the last 10 minutes. Check VPN or network changes.",
          score: 40 });
      }
    }
  }

  if (flaggedProcess && account && forAccount.length >= 5) {
    const successes = history.filter(e => e.user === account && e.outcome === "success" && e.timestamp < event.timestamp);
    const latest = successes.reduce((time, e) => e.timestamp > time ? e.timestamp : time, "");
    const failuresBefore = forAccount.filter(e => e.timestamp < latest).length;
    if (latest && failuresBefore >= 5) {
      signals.push({ engine: "correlation", title: "Failed sign-ins, successful access and suspicious process",
        detail: failuresBefore + " failures preceded a successful sign-in and a rule-matched process on the same host and account within 10 minutes. Verify that the sessions are related.",
        score: 94, technique: "T1078" });
    }
  }
  return signals;
}

export function indicatorSignals(event: SecurityEvent, indicators: Indicator[]): Evidence[] {
  if (!indicators.length) return [];
  const fields = ["query", "dns.rrname", "dns.question.name", "http.hostname", "tls.sni", "server_name",
    "destination.domain", "url.domain", "file.hash.md5", "file.hash.sha1", "file.hash.sha256",
    "process.hash.sha256", "fileinfo.sha256", "Hashes", "winlog.event_data.Hashes"];
  const values = [event.message, event.command, event.process, ...fields.map(k => fieldValue(event.raw, k))];
  // Preserve dots and hyphens within a hostname. Never match a parent domain by substring.
  const tokens = new Set(values.join(" ").toLowerCase().split(/[^a-z0-9_.-]+/).map(t => t.replace(/\.$/, "")).filter(Boolean));
  const endpoints = new Set([origin(event.src_ip), origin(event.dst_ip)].filter(Boolean));
  const hits: Evidence[] = [];
  for (const i of indicators) {
    const value = i.value.trim().toLowerCase().replace(/\.$/, "");
    if (!value || !["ip", "domain", "hash"].includes(i.type)) continue;
    const match = i.type === "ip" ? endpoints.has(origin(i.value)) : tokens.has(value);
    if (match) hits.push({ engine: "intelligence", title: "Threat indicator match", detail: i.type + ": " + i.value + ". " + (i.source ? "Source: " + i.source + ". " : "") + i.note, score: 90 });
  }
  return hits;
}
