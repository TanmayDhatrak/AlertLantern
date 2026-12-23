# Command model

This model reads the command line of a Windows process event and answers one question: does the wording resemble known attack commands? It replaced a text baseline that was trained on 40 authored sentences.

It is a logistic regression over words, word pairs and letter groups. A letter group is three or four neighbouring letters of a word, so a joined or renamed word can still look familiar. The app reads the model from [command-model.json](../data/command-model.json), which holds 12,000 weights in 175 KB. No outside service is called.

## What it adds to an event

- It scores events with `source: "windows"`, `action: "process"` and a command line. Other events get no evidence from it.
- A score at or above 0.8741 adds the finding "Command resembles known attack commands" with up to three words or pairs that raised the score. If only letter groups raised it, those are shown.
- The finding carries 45 risk points. This stays below the 55-point alert threshold, so the model never opens an alert alone. It adds up to three points to an event that another engine has flagged.
- It does not name an ATT&CK technique. An unflagged command is not proof that the command is safe.

User names, addresses, long numbers and encoded text are masked before scoring. The words shown come from the model's fixed list.

## Results

These results come from the app's own code reading the original commands. The techniques and the Windows 10 machine were kept out of training. Ranges are 95% intervals.

| Test | Commands | Command model | Without letter groups | Previous text baseline | Rules alone |
|---|---:|---:|---:|---:|---:|
| Attack tests flagged | 248 | **48.0%** (40.1–55.6%) | 41.5% | 7.7% | 8.1% |
| Attack lines from recorded logs flagged | 341 | **17.9%** (11.9–24.9%) | 14.4% | 2.1% | 1.5% |
| Normal commands on the unseen machine flagged | 210 | **0.0%** (0–1.8%) | 0.0% | 3.8% | 2.9% |
| PowerShell documentation examples flagged | 832 | **0.8%** (0.4–1.7%) | 0.4% | 2.3% | 0.0% |
| tldr pages examples flagged | 226 | **3.1%** (1.5–6.3%) | 1.3% | 1.3% | 4.4% |

Letter groups find more attacks and also flag a few more normal examples.

**This test part is no longer fresh.** It was opened several times while the model was developed. As a second check, the same commands were divided afresh ten times. Each time both versions were trained again and chose their settings and alarm level without the new test part.

| Average of ten divisions | With letter groups | Without | Better in |
|---|---:|---:|---:|
| Attack tests flagged | 63.8% | 57.8% | 8 of 10 |
| Recorded attack lines flagged | 24.6% | 20.5% | 8 of 10 |
| Normal commands flagged | 1.2% | 1.1% | 3 of 10 |
| Ranking quality (AUROC) | 0.958 | 0.950 | 10 of 10 |

The attack rate varied from 47.7% to 70.3% between divisions, so it depends strongly on which techniques are in the test. Only a new source of commands can give a truly fresh result.

With the rules and the command model together, 52.0% of the attack tests produce evidence. The rules were scored on single commands here. In the app they also use the events around a command.

## Why not a language model

SecureBERT 2.0, a security language model with 150 million parameters, was fine-tuned three times on the same data. It found 53.2% to 59.3% of the attack tests. A larger word model with up to 100,000 features found 60.9%. The language model did not earn its size, and the hosted app could not load it. The app uses a smaller word model, limited to 12,000 weights. It finds fewer attacks than either.

## Limits

- The attack examples are written tests from one project. Real attackers write commands differently. On lines recorded from other attack demonstrations, the model flags only 17.9%.
- 210 commands from one machine are a small sample. The true false alarm rate there could be as high as 1.8%, which is far above the project's target of five per 10,000 events.
- Administrators use many of the same commands. `reg add`, `wmic` and `findstr` raise the score in legitimate work too.
- It covers English commands on Windows. It does not cover Linux, cloud or network events.
- Changing the wording of a command can lower its score.

## Data and method

| Source | Used for | License |
|---|---|---|
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team/tree/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6) | Attack commands | MIT |
| [tldr pages v2.3](https://github.com/tldr-pages/tldr/releases/tag/v2.3) | Normal commands | CC BY 4.0 |
| [PowerShell documentation](https://github.com/MicrosoftDocs/PowerShell-Docs/tree/7fc681d1cd5cfb1a3129621e5be5d53fcee80f66) | Normal commands | CC BY 4.0, code MIT |
| [evtx-baseline v0.8.5](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5) | Normal commands from four Windows machines | Apache 2.0 |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/tree/4ceed2f4706daf601c212a8f91c113dd85349a2c) | Final test only | GPL 3.0 |

- **Split.** 4,936 commands train the model, 1,024 choose its settings and 1,516 test it. Every technique and documentation page belongs to one part only. Commands that share 80% of their words with a training command were removed from the other parts.
- **Giveaways.** The test project's folder names, technique numbers and stand-in payload names were removed, because they would mark a command as an attack without describing one.
- **Threshold.** It was set on validation data so that 1% of normal commands there would be flagged. The test data played no part in choosing the settings.
- **Shipped data.** The repository holds word weights and results, not the source commands.
