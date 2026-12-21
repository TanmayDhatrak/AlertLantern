export type SecurityEvent = {
  id?: string; timestamp: string; source: string; host: string; user: string;
  action: string; outcome: string; src_ip: string; dst_ip: string;
  process: string; command: string; message: string; raw: Record<string, unknown>;
  sample: boolean; idempotency?: string;
};
export type Evidence = { engine: string; title: string; detail: string; score: number; technique?: string };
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
