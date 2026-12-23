# Search in plain language

Type a question in **Event explorer**. The app turns it into one fixed database query, runs it and shows what it ran. No language model is involved and nothing leaves the app.

## What you can ask

| You want | Example |
|---|---|
| A simple filter | `failed logins on WIN-HR-05 in the last 2 days` |
| One thing after another | `failed logins followed by a success on the same computer` |
| Something that did not happen | `failed logins not followed by a success within 30 minutes` |
| Repetition | `more than 5 failed logins from the same address` |
| Repetition, then something else | `at least 3 failed logins followed by a success by the same user` |
| A parent program | `commands started by Word` |
| Cloud sign-ins, email or DNS | `failed Microsoft 365 sign-ins`, `blocked emails with invoice`, `dns queries yesterday` |
| Records that raised an alert | `suspicious programs by maya.hr yesterday` |
| An exact phrase | `"scheduled task" since 2026-05-01` |

- **Same** can be the computer, the account or the source address. The computer is used if you name none. Records without that detail never match each other.
- **Within** sets the gap between the steps, up to 24 hours. It is one hour if you name none.
- Questions that compare events cover the last 30 days unless you name a period. All times are UTC.
- Fields such as `host:WIN-HR-05`, `user:`, `ip:`, `source:`, `severity:`, `action:`, `outcome:`, `domain:` and `country:` also work.

## What ran

The line above the results says in plain words what the app looked for, including any words it could not use. **Show the exact query** lists the SQL and every value. If the line does not match your question, change the wording.

Words with no special meaning are searched as text. Each one must appear in the message, computer, account, program, command, address or technique.

## Why it is safe

The question can only choose between fixed query parts in [`lib/ask.ts`](../lib/ask.ts). Every value you type is passed separately from the query, so it cannot change it. Each query is limited to your workspace and only reads.

## Limits

- It understands English phrases like those above, one or two steps at a time. A third step is reported as not used.
- Two records with exactly the same time have no known order, so they do not count as one following the other.
- Comparing events takes longer than a simple filter. With 100,000 made-up events on a laptop, a one-hour gap took up to 2 seconds and a 24-hour gap up to 8 seconds.
