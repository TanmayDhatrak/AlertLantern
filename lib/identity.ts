/** Values that logs use for "not recorded". They never connect two records. */
export const ABSENT = ["", "-", "?", "unknown", "none", "undefined", "null", "n/a", "0.0.0.0", "::", "::0", "::ffff:0.0.0.0"];
const absent = new Set(ABSENT);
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
