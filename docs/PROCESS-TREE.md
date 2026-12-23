# Process tree

The same command can be routine or an attack depending on the program that started it. An administrator typing `whoami` in a command window is normal. A Word document that starts `whoami` is not.

AlertLantern stores the parent program of each process start, shows the chain on screen and adds evidence when a parent makes no sense for the command.

## What it reads

| Source | Program | Parent |
|---|---|---|
| Sysmon event 1 | `Image`, `ProcessGuid`, `ProcessId` | `ParentImage`, `ParentProcessGuid`, `ParentProcessId` |
| Windows Security event 4688 | `NewProcessName`, `NewProcessId` | `ParentProcessName`, `ProcessId` |
| ECS and Winlogbeat | `process.name`, `process.entity_id`, `process.pid` | `process.parent.*` |
| Plain JSON or CSV | `process`, `process_guid`, `process_id` | `parent_process`, `parent_process_guid`, `parent_process_id` |

Windows reuses process numbers. A unique ID is preferred. A plain number links two records only when they are on the same computer, within 24 hours, in the right order, and the recorded parent name agrees.

## What it flags

| Relationship | Score | Alert by itself |
|---|---:|---|
| A document program starts a command tool | 82 | Yes |
| A web server starts a command tool | 82 | Yes |
| `svchost`, `services` or `lsass` has the wrong parent | 80 | Yes |
| `mshta` starts a command tool | 76 | Yes |
| WMI starts a shell | 45 | No, management tools do this |
| A script host starts a shell | 45 | No, login scripts do this |
| A command traces back to a document or web server through other programs | 45 | No, the earlier step already raised one |

The lists are fixed and written by hand in [`lib/process-tree.ts`](../lib/process-tree.ts). Nothing in a log can change them.

## Measured on public logs

The relationships were written first and then measured once, without changes afterwards.

| Data | Result |
|---|---|
| Four normal Windows machines, 6,394 process starts ([evtx-baseline](https://github.com/NextronSystems/evtx-baseline) 0.8.5) | 0 flagged |
| 132 recordings of attack techniques, 841 process starts ([EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)) | 15 recordings flagged. Recordings with an alert rose from 4 to 13 |

**Read these numbers with care.** The normal machines are test systems with little office or web server work, so they cannot show how often a real company's macros or scripts would be flagged. Most recordings hold a technique that does not involve an unusual parent, so the tree cannot help there. No result comes from a live company network.

## Limits

- The tree contains only programs that were logged. Event 4688 needs process creation auditing, and its command line needs a separate Windows setting.
- An attacker can fake the parent program. An ordinary parent does not prove that a command is safe.
- A tree covers one computer, 24 hours either side of the event and up to 60 programs.
