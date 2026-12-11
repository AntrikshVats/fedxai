import { useEffect, useState } from 'react'
import { CLASSES, STRATEGY_LABEL, api, fmt, useAction, useApi } from '../api'
import { Heatmap } from '../components/charts'
import { Async, Banner, Card, ClassBadge, Icon, PageHeader, Segmented } from '../components/ui'

export default function Models() {
  const val = useApi('/api/models/validation')
  const reload = useAction(() => api.post('/api/models/reload'))
  return (
    <>
      <PageHeader eyebrow="Research" title="Models & Performance"
        subtitle="Integrity of the frozen production artifacts and their measured behaviour on the labelled data available locally."
        actions={<button className="btn" disabled={reload.pending} onClick={async () => { if (await reload.run()) val.reload() }}><Icon name="refresh" size={14} />Reload from disk</button>} />
      <div className="stack">
        <Banner kind="warn" title="No verified production test-set metric exists.">
          The deployed 4-class models were trained outside this repository; the earlier “99%+” figure came from a different 3-class run and has been withdrawn. Numbers below are measured here on small local datasets and labelled with their limitations.
        </Banner>
        {reload.error && <Banner kind="error">{reload.error.message}</Banner>}
        <Evaluation />
        <Async state={val}>
          {(v) => (
            <div className="grid g-2">
              <Card title="Artifact validation" subtitle={`${v.checks.filter(c => c.passed).length}/${v.checks.length} checks passed`}>
                <div className="table-wrap scroll-y" style={{ maxHeight: 340 }}>
                  <table className="tbl"><tbody>{v.checks.map(c => (
                    <tr key={c.check}><td className="mono small">{c.check}</td><td className="small muted">{c.detail}</td>
                      <td className="right">{c.passed ? <span className="badge badge-good"><Icon name="check" size={12} />pass</span> : <span className="badge badge-critical">fail</span>}</td></tr>))}</tbody></table>
                </div>
              </Card>
              <Card title="Artifact manifest (SHA-256)" subtitle="Protected files; regression tests fail if any byte changes">
                <div className="table-wrap scroll-y" style={{ maxHeight: 340 }}>
                  <table className="tbl"><tbody>{Object.entries(v.manifest_sha256).map(([f, h]) => (
                    <tr key={f}><td className="mono small">{f}</td><td className="mono tiny faint">{h.slice(0, 16)}…</td></tr>))}</tbody></table>
                </div>
                <div className="tiny faint mt-8">{v.aggregation_note}</div>
              </Card>
            </div>
          )}
        </Async>
      </div>
    </>
  )
}

function Evaluation() {
  const [dataset, setDataset] = useState('attack_examples')
  const [strategy, setStrategy] = useState('weighted')
  const [res, setRes] = useState(null)
  const act = useAction(() => api.post('/api/federation/evaluate', { dataset, strategy }))
  useEffect(() => { act.run().then(r => r && setRes(r)) }, [dataset, strategy]) // eslint-disable-line react-hooks/exhaustive-deps
  const order = res?.classes || []
  return (
    <Card title="Measured performance of the production ensemble"
      subtitle={res ? res.dataset_description : 'Loading…'}
      actions={<div className="row">
        <Segmented value={dataset} onChange={setDataset} options={[{ value: 'attack_examples', label: 'attack_examples (40)' }, { value: 'local_dataset', label: 'local_dataset (1,778)' }]} />
        <select className="select" style={{ width: 150 }} value={strategy} onChange={(e) => setStrategy(e.target.value)} aria-label="Strategy">{Object.entries(STRATEGY_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
      </div>}>
      {act.error && <Banner kind="error">{act.error.message}</Banner>}
      {res && (
        <>
          <div className="grid g-5">
            {[['Accuracy', fmt.pct(res.accuracy, 2)], ['Balanced accuracy', fmt.pct(res.balanced_accuracy, 2)], ['Macro-F1', res.macro_f1.toFixed(4)], ['MCC', res.mcc.toFixed(4)], ['ECE', res.ece.toFixed(4)]].map(([k, v]) => (
              <div key={k} className="card inset stat"><div className="stat-label">{k}</div><div className="stat-value" style={{ fontSize: 20 }}>{v}</div></div>))}
          </div>
          <div className="grid g-2 mt-16">
            <div>
              <div className="hr-label">Confusion matrix (rows = true, columns = predicted)</div>
              <Heatmap rows={order} cols={order.map(c => c.split(' ')[0])} values={res.confusion_matrix} domain={[0, Math.max(...res.confusion_matrix.flat())]}
                format={(v) => String(v)} cell={58} labelWidth={110} title={(r, c) => `true ${r} → predicted ${c}`} />
            </div>
            <div>
              <div className="hr-label">Per-class</div>
              <table className="tbl">
                <thead><tr><th>Class</th><th className="num">Precision</th><th className="num">Recall</th><th className="num">F1</th><th className="num">FPR</th><th className="num">n</th></tr></thead>
                <tbody>{CLASSES.map(c => { const p = res.per_class[c]; return (
                  <tr key={c}><td><ClassBadge cls={c} /></td><td className="num">{p.precision.toFixed(3)}</td><td className="num">{p.recall.toFixed(3)}</td><td className="num">{p.f1.toFixed(3)}</td><td className="num">{p.false_positive_rate.toFixed(3)}</td><td className="num">{p.support}</td></tr>) })}</tbody>
              </table>
              <div className="tiny faint mt-12">
                {dataset === 'attack_examples'
                  ? 'Sanity check only: 40 reference flows of undocumented provenance, possibly seen during training.'
                  : 'Out-of-distribution: features come from the project extractor and 77% of rows are template-generated. All local "DDoS" rows match the DoS template, so DDoS → DoS confusion is expected.'}
                {' '}Log-loss {res.log_loss.toFixed(3)} · Brier {res.brier.toFixed(3)} · aggregation {res.aggregation_time_ms.toFixed(2)} ms.
              </div>
            </div>
          </div>
        </>
      )}
    </Card>
  )
}
