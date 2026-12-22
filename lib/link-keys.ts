import { identity, origin } from "./context-signals";
import { fieldValue } from "./event-fields";

// Values that can connect two alerts besides a host or account. They are weaker evidence: many people can
// share one gateway address, and a common system file has the same hash everywhere.

/** A source address that can identify a remote party. Loopback, link-local and multicast addresses cannot. */
export function sourceAddress(value: unknown): string {
  const ip = typeof value === "string" ? origin(value) : "";
  if (ip.includes(":")) return ip === "::1" || /^(?:fe[89ab]|ff)/.test(ip) ? "" : ip;
  return /^(?:0|127|169\.254|22[4-9]|2[3-5]\d)\./.test(ip) ? "" : ip;
}

const LENGTH = { md5: 32, sha1: 40, sha256: 64 } as const;
type Kind = keyof typeof LENGTH;
// Hashes of empty content say nothing about a file.
const EMPTY = new Set(["d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]);

/** File hashes in recognised fields, strongest first. Import hashes and hashes in free text are ignored. */
export function fileHashes(raw: Record<string, unknown>): string[] {
  const listed = new Map([...fieldValue(raw, "Hashes", "winlog.event_data.Hashes", "Event.EventData.Hashes")
    .matchAll(/(?:^|[\s,;])(MD5|SHA1|SHA256)=([\da-f]+)/gi)].map(m => [m[1].toLowerCase(), m[2]]));
  const out: string[] = [];
  for (const kind of ["sha256", "sha1", "md5"] as Kind[]) {
    const found = ["file.hash.", "process.hash.", "fileinfo."].map(p => fieldValue(raw, p + kind));
    for (const value of [...found, listed.get(kind) ?? ""]) {
      const hash = identity(value).toLowerCase();
      if (hash.length === LENGTH[kind] && /^[\da-f]+$/.test(hash) && !/^0+$/.test(hash) && !EMPTY.has(hash) && !out.includes(hash)) out.push(hash);
    }
  }
  return out;
}
