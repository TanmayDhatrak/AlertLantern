# Microsoft 365, email and DNS logs

The app recognizes these records by their own field names. Send them as JSON through the same intake as other logs. Nothing is looked up online.

## What it reads

| Log | Recognized by | Main fields |
|---|---|---|
| Microsoft Entra sign-ins | `userPrincipalName` with a status or app name, also inside `properties` | account, address, country, result |
| Microsoft 365 audit records | `Operation` with `Workload`, `RecordType` or `CreationTime` | account, address, settings that changed |
| Email gateway | a sender and a recipient address, also in Defender or ECS names | sender, recipient, reply address, subject, attachments, DMARC result, delivered or blocked |
| DNS | Zeek and Suricata DNS records, Sysmon event 22 and ECS `dns.question.name` | computer or client address, name, whether it exists |

Microsoft 365 and the email gateway are shared services, not computers. Two people who both use them are never linked because of that.

## What it warns about

| Finding | Points | Limit |
|---|---:|---|
| Sign-in approved after repeated prompts | 88 | 3 or more refused prompts in the 10 minutes before |
| Email attachment that can run a program | 72 | by file name |
| Sender domain imitates your own | 78 | one character differs, or letters only look the same. Names under 5 letters are not compared. |
| Email pretends to come from your own domain | 74 | your domain as sender, DMARC failed |
| Possible data transfer hidden in DNS queries | 78 | 20 different long names under one domain in 10 minutes |
| Sign-ins from two countries close together | 72 | 3 hours or less, new country for this account in 30 days |
| Many DNS queries for names that do not exist | 66 | 25 different domains in 10 minutes |
| First sign-in from this country | 45 | after 10 known sign-ins |
| Email attachment that can hold macros | 45 | by file name |
| Replies go to a different private mailbox | 40 | |
| Unusually long DNS name | 35 | 70 characters before the domain |

Findings below 55 points are notes. They raise no alert alone. Blocked email stays a note.

Five curated rules cover Microsoft 365 settings: mailbox rules that forward, hide or delete mail, forwarding of a whole mailbox, app permissions, new administrator roles and an audit log that was turned off.

## Limits

- All limits are starting points. They were tested with made-up records only, not with logs of a real company.
- A VPN or a mobile network can look like a sign-in from another country. The country is used only if the log names it.
- Attachments are judged by name. Their content is never opened.
- The registered domain is found with a short list of endings such as `.co.uk`, not with the full public list.
- There is no connection to Microsoft 365. You export the records and send them yourself. The optional [collector](COLLECTOR.md) requires a message, command or event ID in every record, so it does not accept raw sign-in records yet. Use the import form or the API.
