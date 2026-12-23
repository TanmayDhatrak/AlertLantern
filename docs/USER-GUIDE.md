# AlertLantern operator guide

## Try a sample investigation

1. [Start the local lab](OPERATIONS.md) and sign in at [127.0.0.1:8789](http://127.0.0.1:8789/) using the password from `.sites-runtime/lab-password`. On an empty workspace use **Load sample dataset**, or open **Ingest events**. Reimporting the samples skips duplicates.
2. Select **Samples**. **Live only** hides samples and **All data** includes both. The activity chart covers 24 hours. Open an hour, severity or source to inspect its records. Critical and active totals count unresolved findings. The live update indicator reflects dashboard refreshes. Check the latest event time separately to confirm collector activity.
3. Open **Alert queue** and select a finding. Inspect the source event, evidence and related timeline. Choose **Review evidence** and ask “What evidence is missing?” The response describes a limited set of records. Choose **Map related alerts** to see alerts in the same scope that share the host, account, source IP or file hash within 72 hours. Dashed lines share only an address or file. Each numbered node in the drawing matches the numbered list item. Both open that alert. Use **Back** or the history trail to return. Shared hosts or IPs alone do not prove a link.
4. Choose **Create investigation from alert**. Review the title and severity, then create the case. Use **Link existing alert** for an unassigned alert in the same sample or live scope. Add a task, check it off when reviewed and record the reasoning in the analyst notebook. If another change conflicts with yours, refresh the investigation before trying again.
5. Choose an alert disposition and case status separately. After three false-positive marks on matching alerts, new ones like them get a lower priority and say why. They stay in the queue. Change one of the earlier alerts to undo it. **Settings** lists what the app has learned. Marking a case contained records a human decision. The application executes no endpoint commands.
6. **Remove samples** deletes sample events and their alerts. It preserves existing cases, notes, live records, benchmarks and indicators. A sample case can remain after its linked alerts are removed. Previously saved snapshots have their own retention cycle.

## Follow an incident

1. Open **Incident stories** and choose an incident. Read the summary, then the lines from top to bottom. Select a line to open its record.
2. Read **What is not known** before you decide. **Open a case** links all alerts that have no case yet.
3. Open **People & computers** to see who and what collected the most findings. Open an entry to see why. See [how stories and scores work](INCIDENTS.md).

## Write a rule

Open **Rule workshop**, choose **Remote control tool** and select **Save and test**. In the browser demo the test finds two matches: one from IT support and one that nobody noticed. Under **Except**, add the account `it-support` and test again. Turn the rule on when only the right match is left. See the [rule guide](RULES.md).

## Practice an investigation

Open **Practice cases**. Under **Live attacks**, records arrive while a clock runs. Take a computer off the network, disable an account, block an address or ask someone, then give your verdict. Your score depends on the damage you prevented, your speed, your verdict and whether you left the right people alone. You can pause at any time.

Under **Cases without a clock**, choose one of five made-up incidents. Read the records, then give your verdict, pick the records that belong to the attack and choose the first action. You get a score out of 100, the reason for each answer and notes on what you missed. Selecting everything does not pay, because a wrong record cancels a right one. One case is a false alarm. Answers are not saved.

## Work with reviewed data

- Review and authorize the source before import. Redaction can miss sensitive details. Never paste secrets into notes or questions. Use [collector guidance](COLLECTOR.md) for offline checks. Keep real exports out of the source directory.
- In **Event explorer**, ask in plain words, such as `failed logins followed by a success on the same computer`. The line above the results says what the app looked for. **Show the exact query** lists every detail. See [what you can ask](SEARCH.md). Page through the results. The event export covers the current page.
- In **Threat intelligence**, owners can paste reviewed indicators. A Feodo Tracker preview is available on deployments with outbound access. The local lab disables remote requests. Check the source and values before importing. The feed may be empty or unavailable. New indicators apply to future live intake. **Automatic updates** can download the Feodo Tracker list once a day. Turning it on means its entries are used without a review step. If a download fails or the list is suddenly much shorter, the previous list stays in use and the page shows why. To accept a shorter list, import it yourself with the refresh and shorter list options. The watchlist shows active entries first. **Retired or expired** lists entries that no longer match, with the date they stopped and whether a source refresh retired them. They stay stored for audit and backups.
- In **ATT&CK coverage**, distinguish configured rule mappings from validated detection coverage. In **Reports & evaluation**, review the selected data scope and dataset limitations. See [evaluation](EVALUATION.md) before interpreting performance.

## Settings and recovery

Check engine availability, roles, audit results and snapshot timestamps. Workspace owners can issue and revoke collector tokens. Store each newly issued token securely when it is displayed. Collector delivery to the lab also requires its separate gateway password. A token alone cannot open the dashboard.

Evidence review works without a model. [Investigation modes](INVESTIGATOR.md) explain optional local ranking and explicit hosted selection. Protect downloaded evidence packets and backups as sensitive files. An on-demand export captures the current workspace. The stored snapshot reflects an earlier eligible write. Use the [offline restore guide](OPERATIONS.md) to validate a copy before planning recovery.
