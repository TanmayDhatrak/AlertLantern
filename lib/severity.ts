export function severityFor(risk: number) { return risk >= 90 ? 'critical' : risk >= 75 ? 'high' : risk >= 55 ? 'medium' : risk >= 30 ? 'low' : 'info'; }
