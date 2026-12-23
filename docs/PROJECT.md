# What AlertLantern is for

A security analyst can spend more time reconstructing an incident than investigating it. A sign-in record lives in one log, a process record in another, and the analyst's reasoning in a separate ticket. AlertLantern brings the alert, the supporting records and the decision into one workspace.

The project is a defensive investigation lab for students, analysts and detection engineers. It helps people practice triage, test a detection rule and explain why they opened or dismissed a case. Every response decision stays with a person.

## A case you can investigate

[Open the browser demo](https://tanmaydhatrak.github.io/TanmayPortfolio/alertlantern/) and find **Successful login after repeated failures** in the alert queue.

| Observation | What it suggests | What you still need to verify |
|---|---|---|
| Six failed sign-ins on one account | A password problem or repeated attempts | Was the source expected for this user? |
| A success from the same address | The account may have become accessible | Did the account owner complete that sign-in? |
| An unusual process on the same host a minute later | Possible activity following access | Do the session details tie the process to the sign-in? Was it approved work? |

Choose **Review evidence** to see the timeline and ask what is missing. Link relevant alerts in a case, record an alternative explanation and assign a follow-up task to yourself. Timing alone cannot prove these records describe a single incident.

## What we built

- **Collection.** The Python collector validates reviewed files, prepares stable identifiers and can queue batches locally. After a delivery interruption the queue can replay a batch without dropping the unacknowledged records.
- **Detection.** The engine normalizes events and combines 24 curated rules, rules written in the workspace, ten-minute correlations, indicator matching, process trees and statistical signals. ATT&CK mappings give a common vocabulary for reviewing findings.
- **Investigation.** Analysts can filter alerts, compare nearby events, review evidence, link cases, add notes and track tasks. The default investigator uses recorded evidence. An optional model can prioritize a predefined review step. No model takes containment actions.
- **Your own rules.** Write a rule and test it on past events before it goes live.
- **Incident stories.** Related alerts become one timeline, and different findings about one account or computer add up to a risk score.
- **Practice.** Three live attacks unfold while a clock runs. Five made-up incidents without a clock score your verdict, the records you picked and your first action, then explain what you missed.
- **Operations.** The application includes role checks, request limits, audit signatures and recovery tools. Tests cover sample isolation, replay and restoration.
- **Evaluation.** The current flow model measured 95.48% precision and 72.14% recall on distinct unseen rows in one dataset. Missing more than a quarter of those attacks is a reason to keep it advisory. Independent performance across environments remains unverified.

## Which version should I use?

| Version | Best use | Where data lives |
|---|---|---|
| Browser demo | Try the investigation without an account | Temporary memory in the current tab. Reloading resets the exercise. |
| Local lab | Run the application, explore cases and contribute tests | Local files and a private loopback gateway. |
| Independent deployment | Operate a dedicated workspace after identity, privacy and recovery review | The operator's own database and snapshot storage. |

The browser demo uses the same React interface, API handlers and detection engine as the lab. It replaces hosted storage with SQLite in the browser. The demo has no access to private deployments and does not accept collector uploads.

## Where contributors can help

Start with the [contribution guide](../CONTRIBUTING.md) and [roadmap](../ROADMAP.md). A useful first change is a pair of synthetic records, one showing the behavior a rule should recognize and one showing a benign look-alike it should ignore. Include the expected result and the reason. See the [architecture](ARCHITECTURE.md), [model evaluation](FLOW-MODEL.md), [family holdouts](VALIDATION.md) and [release history](../CHANGELOG.md) for the evidence behind current behavior.
