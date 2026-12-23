# Incident stories and risk scores

## Incident stories

**Incident stories** joins alerts that belong together and writes down what happened. Open a story from the list, or select **Read the incident story** in an alert.

A story shows how it began, what followed, what was affected, what is not known and what to check next. Every line opens the record it comes from. The text is built from fixed sentences and recorded fields. No language model takes part.

How alerts are joined:

- The same computer, at most 4 hours apart.
- The same person, at most 12 hours apart. `HARBOR\lee.morgan` and `lee.morgan@harborbakery.example` count as one person.
- At most 72 hours and 50 alerts in one story.
- A computer or account with alerts from more than 8 others does not join them, because it is probably shared.
- Alerts that share only an address are listed as **possibly related** and stay separate.
- False positives are left out. Sample and live alerts never mix.

Small warnings and sign-ins around the alerts fill the gaps. The story says why each line is there.

**Open a case** links every alert that has no case yet and copies the story into the case. **Download story** saves it as a text file.

## People and computers

**People & computers** ranks who and what collected the most findings in 14 days.

- Each different finding counts once, at its highest value. Repeating one warning does not raise the score.
- A finding loses half its weight every 3 days.
- False positives do not count.
- The score runs from 0 to 99 and rises more slowly the higher it gets. Open an entry to see every reason and its points.

When four different small warnings about one account or computer come together within 7 days, on at least two days, the app raises one alert: **Several small warnings over days**.

## Limits

- Close in time does not mean same cause. The story says so, and you decide.
- Two people with the same account name in different domains are joined. The page shows every spelling, so check them.
- The list uses the newest 500 alerts, and the scores use the newest 5,000 findings. Both pages say when they had to stop.
- The time limits, points and half-life are starting points. They were tested with made-up data only.
