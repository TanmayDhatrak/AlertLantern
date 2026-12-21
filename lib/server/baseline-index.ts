import type { BaselineHistory } from '../behavior';
import { identity } from '../context-signals';

type Groups = Map<string, BaselineHistory[]>;
const key = (value: string) => identity(value).toLowerCase();

function append(groups: Groups, value: string, row: BaselineHistory) {
  const id = key(value);
  if (!id) return;
  const rows = groups.get(id);
  if (rows) rows.push(row);
  else groups.set(id, [row]);
}

/** One intake request, one owner and scope. The scorer still checks time and scope. */
export class BaselineIndex {
  private readonly accounts: Groups = new Map();
  private readonly hosts: Groups = new Map();

  constructor(history: BaselineHistory[]) {
    for (const row of history) this.add(row);
  }

  add(row: BaselineHistory) {
    append(this.accounts, row.user, row);
    append(this.hosts, row.host, row);
  }

  forEvent(event: BaselineHistory) {
    const account = this.accounts.get(key(event.user));
    const host = this.hosts.get(key(event.host));
    if (!account || !host) return account ?? host ?? [];
    // Both maps point to the same rows, including events accepted earlier in this batch.
    return [...new Set([...account, ...host])];
  }
}
