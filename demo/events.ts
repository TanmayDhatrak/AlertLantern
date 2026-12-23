// Extra synthetic events for the browser demo only. The shared 44-event sample set stays unchanged.
// They show what the shared set cannot: a host volume baseline, alerts linked only by an address or a
// file, and the same command started by a document and by an administrator. Names, addresses and the file hash are made up.
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const FILE_HASH = "c0de".repeat(16);
/** The address behind the repeated sign-in failures in the shared samples. */
const SHARED_ADDRESS = "192.0.2.44";

type Rows = Record<string, unknown>[];
const at = (time: number) => new Date(time).toISOString();
const OWN = "harborbakery.example";

/** One incident across three kinds of logs: an email, the laptop that opened it, and the cloud account behind it. */
function mailToCloud(rows: Rows, begin: number) {
  const person = "lee.morgan@" + OWN, laptop = "WIN-SALES-07", minute = (n: number) => at(begin + n * 60_000);
  const cloud = (time: string, extra: Record<string, unknown>) => rows.push({ timestamp: time, ...extra });
  const signIn = (time: string, code: number, ip: string, country: string) => cloud(time, { userPrincipalName: person, appDisplayName: "Office Portal",
    status: { errorCode: code }, ipAddress: ip, location: { countryOrRegion: country } });
  // A few normal days first, so that a new country stands out.
  for (let day = 4; day > 0; day--) signIn(at(begin - day * DAY), 0, "192.0.2.90", "CA");
  signIn(minute(-20), 0, "192.0.2.90", "CA");
  rows.push({ timestamp: minute(0), source: "email", sender: "billing@harb0rbakery.example", recipient: person, subject: "Invoice 4471 is overdue",
    attachments: ["Invoice-4471.docm"], sender_ip: "198.51.100.71", delivery: "delivered" });
  const run = (n: number, id: string, parent: [string, string], process: string, command: string) => rows.push({ timestamp: minute(n), host: laptop, source: "windows",
    message: "Process started", action: "process", user: "HARBOR\\lee.morgan", process, command, parent_process: parent[1],
    process_guid: "sample-process-sales-" + id, parent_process_guid: "sample-process-sales-" + parent[0] });
  run(12, "word", ["mail", "outlook.exe"], "winword.exe", "winword.exe Invoice-4471.docm");
  run(13, "shell", ["word", "winword.exe"], "cmd.exe", "cmd.exe /c invoice-step.cmd");
  run(14, "script", ["shell", "cmd.exe"], "powershell.exe", "powershell.exe -NoProfile -File invoice-step.ps1");
  // Data hidden in names: many long, different lookups under one domain.
  for (let i = 0; i < 21; i++) rows.push({ timestamp: at(begin + 16 * 60_000 + i * 20_000), host: laptop, source: "windows", event_id: 22, provider: "Microsoft-Windows-Sysmon",
    User: "HARBOR\\lee.morgan", QueryName: `${(i * 7919 + 104729).toString(16)}k3v9q2x7m4t8w6z1p5r0${i.toString(36)}.cdn-sync.example`, QueryStatus: "0" });
  run(25, "remote", ["shell", "cmd.exe"], "anydesk.exe", "anydesk.exe --silent");
  for (const n of [38, 39, 41]) signIn(minute(n), 500121, "198.51.100.72", "NZ");
  signIn(minute(42), 0, "198.51.100.72", "NZ");
  cloud(minute(46), { source: "m365", Workload: "Exchange", Operation: "New-InboxRule", UserId: person, ResultStatus: "Succeeded", ClientIP: "198.51.100.72",
    Parameters: [{ Name: "ForwardTo", Value: "archive@harb0rbakery.example" }, { Name: "DeleteMessage", Value: "True" }] });
}

/** Nothing here is worth an alert alone. Together, over four days, it is. */
function slowBuildUp(rows: Rows, now: number) {
  const person = "robin.kerr", computer = "WIN-LAB-08";
  rows.push({ timestamp: at(now - 3 * DAY), source: "email", sender: "offers@parcel-news.example", recipient: person + "@" + OWN, subject: "Delivery form", attachments: ["delivery-form.xlsm"], delivery: "delivered" });
  // Three mistyped passwords, then the right one.
  for (const [n, code] of [50126, 50126, 50126, 0].entries()) rows.push({ timestamp: at(now - 2 * DAY + n * 60_000), userPrincipalName: person + "@" + OWN, appDisplayName: "Office Portal",
    status: { errorCode: code }, ipAddress: "192.0.2.91", location: { countryOrRegion: "CA" } });
  rows.push({ timestamp: at(now - DAY), host: computer, source: "windows", event_id: 22, provider: "Microsoft-Windows-Sysmon", User: "HARBOR\\" + person,
    QueryName: "a7f3k9d2m5q8w1z4x6c0v3b7n9l2j5h8g1f4d7s0a3p6o9i2u5y8t1r4.e7w0q3k6j9h2g5f8d1s4a7.metrics-relay.example", QueryStatus: "0" });
  rows.push({ timestamp: at(now), host: computer, source: "windows", message: "Process started", action: "process", user: "HARBOR\\" + person,
    process: "C:\\Users\\robin.kerr\\Downloads\\free-converter.exe", command: "free-converter.exe /quiet", parent_process: "explorer.exe" });
  rows.push({ timestamp: at(now + 60_000), host: computer, source: "windows", message: "Process started", action: "process", user: "HARBOR\\" + person,
    process: "net.exe", command: "net group \"Domain Admins\" /domain", parent_process: "free-converter.exe" });
}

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
  // whoami twice. On the first host a document started it, on the second an administrator typed it.
  const start = (n: number, host: string, user: string, id: string, parent: [string, string], process: string, command: string) =>
    add(minute(n), host, "Process started", { action: "process", user, process, command, parent_process: parent[1],
      process_guid: `sample-process-${id}`, parent_process_guid: `sample-process-${parent[0]}` });
  start(36, "WIN-HR-05", "hr-assistant", "word", ["hr-desktop", "explorer.exe"], "winword.exe", "winword.exe sample-invoice.docm");
  start(37, "WIN-HR-05", "hr-assistant", "shell", ["word", "winword.exe"], "cmd.exe", "cmd.exe /c sample-step.cmd");
  start(38, "WIN-HR-05", "hr-assistant", "identity", ["shell", "cmd.exe"], "whoami.exe", "whoami /all");
  start(39, "WIN-HR-05", "hr-assistant", "script", ["shell", "cmd.exe"], "powershell.exe", "powershell.exe -NoProfile -File sample-step.ps1");
  start(40, "WIN-IT-06", "it-support", "admin-shell", ["it-desktop", "explorer.exe"], "cmd.exe", "cmd.exe");
  start(41, "WIN-IT-06", "it-support", "admin-identity", ["admin-shell", "cmd.exe"], "whoami.exe", "whoami /all");
  start(43, "WIN-IT-06", "it-support", "remote", ["it-desktop", "explorer.exe"], "anydesk.exe", "anydesk.exe");
  mailToCloud(rows, busy - 3 * HOUR);
  slowBuildUp(rows, busy - 2 * HOUR);
  return rows.map((row, i) => ({ ...row, idempotency_key: `sample-v1-demo-${i}` }));
}
