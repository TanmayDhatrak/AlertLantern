# Write and test your own rules

Open **Rule workshop**. A rule says which records should raise a warning. Test it on stored events before you turn it on.

## First rule

1. Choose a template, or open an event and select **Make a rule from this event**.
2. Under **When**, every line must fit. A line can hold several values, one per row. One of them is enough unless you tick **All of these values must be there**.
3. Under **Except**, add normal cases. One fitting line is enough to ignore a record.
4. Select **Save and test**.
5. Read the result, open the examples and adjust the rule. Turn it on when the result looks right.

Upper and lower case do not matter. `*` stands for any text. Besides the listed fields, **Another field…** reads a field of the original record by its name.

## What the test tells you

| Number | Meaning |
|---|---|
| No alert so far | Matches that nobody was warned about. These are new catches or normal work, so open them. |
| Alert, not decided | Matches that already have an open alert |
| Taken seriously | Matches whose alert someone investigated or resolved |
| Marked as false alarm | Matches whose alert someone marked as a false positive |

The test covers up to 30 days and reads the newest 5,000 events of the chosen kind. It says when it had to stop early. It changes no event and no alert.

## Turning a rule on

- A rule starts off. It can be turned on only after its current version was tested. Editing a rule turns it off again.
- It checks new live events. Stored events and samples stay as they are.
- **Low** adds a note with 40 points and raises no alert. **Medium** (65), **High** (80) and **Critical** (92) raise one.
- A rule can only add a warning. It never hides one.
- Alerts name your rule and say which lines matched. Live practice drills use your rules too.

Viewers can read rules. Analysts and owners can change them. Every change is in the audit trail, and backups include the rules.

## Limits

- A workspace holds up to 50 rules. A rule has up to 10 lines under each heading and 60 values in total. A value has up to 200 characters.
- A rule looks at one record. It cannot count or compare records.
- A rule that matches too much makes work. If the test shows more than 20 alerts on one day, make it narrower or choose **Low**.
- **Copy as Sigma** writes the rule in the common [Sigma](https://sigmahq.io/) format. Check field names before you use it in another product. The app does not import Sigma files.
- A good test result on the past is not proof for the future.
