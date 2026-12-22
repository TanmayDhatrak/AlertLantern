// Extra synthetic events for the browser demo only. The shared 44-event sample set stays unchanged.
// They show two features the shared set cannot: a host volume baseline and alerts linked only by an
// address or a file. Names, addresses and the file hash are made up.
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const FILE_HASH = "c0de".repeat(16);
/** The address behind the repeated sign-in failures in the shared samples. */
const SHARED_ADDRESS = "192.0.2.44";

export function demoEvents(now = Date.now()) {
  const rows: Record<string, unknown>[] = [];
  const add = (time: number, host: string, message: string, extra: Record<string, unknown>) =>
    rows.push({ timestamp: new Date(time).toISOString(), host, source: "windows", message, ...extra });
  // Host volume counts UTC hours, so the busy period uses the last complete hour and never spans two.
  const busy = Math.floor(now / HOUR) * HOUR - HOUR;
  const minute = (n: number) => busy + n * 60_000;
  // Several accounts share the server. None of them is unusually busy, only the server is.
  const accounts = ["share-sales", "share-legal", "share-design", "share-support"];
  const connection = (time: number, i: number) => add(time, "WIN-FILE-04", "File share connection accepted",
    { action: "network", outcome: "success", user: accounts[i % 4], src_ip: `198.51.100.${10 + i % 4}` });

  // Five quiet days with at most one event an hour, then twelve events in one hour.
  for (let i = 0; i < 20; i++) connection(busy - (5 - Math.floor(i / 4)) * DAY + (i % 4) * 2 * HOUR, i);
  for (let i = 0; i < 11; i++) connection(minute(2 + i * 4), i);
  // The twelfth event crosses the limit. Volume alone never raises an alert, so a sensor also reports it.
  add(minute(46), "WIN-FILE-04", "Sensor signature matched on a file share connection",
    { action: "network", outcome: "alert", src_ip: SHARED_ADDRESS });
  // The same made-up file on two hosts with different accounts.
  add(minute(50), "WIN-FILE-04", "Scheduled task created", { action: "process", process: "sample-update.exe", user: "file-admin",
    command: "schtasks /create /tn SampleUpdate /tr sample-update.exe", file: { hash: { sha256: FILE_HASH } } });
  add(minute(54), "WIN-HR-05", "Remote execution tool started", { action: "process", process: "sample-update.exe", user: "hr-assistant",
    command: "psexec.exe -s sample-update.exe", file: { hash: { sha256: FILE_HASH } } });
  return rows.map((row, i) => ({ ...row, idempotency_key: `sample-v1-demo-${i}` }));
}
