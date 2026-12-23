export type SecurityEvent = {
  id?: string; timestamp: string; source: string; host: string; user: string;
  action: string; outcome: string; src_ip: string; dst_ip: string;
  process: string; command: string; message: string; raw: Record<string, unknown>;
  sample: boolean; idempotency?: string;
  // Recorded for process starts only. IDs carry their kind: "guid:…" or "pid:…".
  parent?: string; process_id?: string; parent_id?: string;
  // Country of a sign-in, when the log names it. Queried name of a DNS record, or sender domain of an email.
  country?: string; domain?: string;
};
export type Evidence = { engine: string; title: string; detail: string; score: number; technique?: string;
  /** The workspace rule behind this item, if a person wrote it. */
  rule?: string };
export type Finding = { risk: number; severity: string; title: string; techniques: string[]; evidence: Evidence[]; summary: string };
export type Indicator = { value: string; type: string; note: string; source?: string | null };
export type Selection = Record<string, string | number | (string | number)[]>;
export type Rule = {
  id: string; title: string;
  logsource: { product?: string; category?: string };
  detection: {
    selection: Selection;
    selection_alt?: Selection;
    filter?: Selection;
    condition: string;
  };
  level: string; score: number; technique: string; description: string; remediation: string;
};
