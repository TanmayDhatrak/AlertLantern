import scores from '../data/flow-evaluation.json';

const percent = (value: number) => (value * 100).toFixed(1) + '%';
const count = (value: number) => value.toLocaleString('en-US');

export function FlowReport() {
  const subset = scores.distinctUnseen;
  return (
    <section className="panel target-panel" aria-labelledby="flow-title">
      <h2 id="flow-title">Network flow evaluation</h2>
      <p className="subtext">UNSW-NB15 · Advisory model · Score threshold {scores.threshold}</p>
      <div className="target-grid">
        {([
          ['Precision', percent(subset.precision), 'of flagged flows were labeled attacks'],
          ['Recall', percent(subset.recall), 'of labeled attacks were found'],
          ['False alarms', Math.round(subset.falsePositivesPer10k), 'per 10,000 benign flows'],
        ] as const).map(([label,value,detail]) =>
          <div key={label}><span>{label}</span><strong>{value}</strong><small>{detail}</small></div>
        )}
      </div>
      <p style={{fontSize:14,lineHeight:1.6,marginTop:20}}>
        These results cover {count(subset.n)} distinct flows with measurements absent from training and calibration.
        The model missed {count(subset.fn)} labeled attacks and flagged {count(subset.fp)} benign flows.
        Its score alone cannot create an alert.
      </p>
      <details style={{fontSize:14,lineHeight:1.6,marginTop:14}}>
        <summary style={{cursor:'pointer'}}>Compare the full published test split</summary>
        <p>Across {count(scores.test.n)} flows, precision was {percent(scores.test.precision)} and recall was {percent(scores.test.recall)}.
          {' '}{count(scores.overlap)} records repeated measurements used in training or calibration.
          The results above exclude these and count each remaining combination once.
          Both tests measure one network dataset. Windows activity and overall SOC accuracy require separate evaluation.</p>
      </details>
    </section>
  );
}
