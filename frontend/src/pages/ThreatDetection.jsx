import { useRef, useState } from 'react'
import { CLASSES, FEATURES, SAMPLES, STRATEGY_LABEL, api, fmt, useAction } from '../api'
import { AlertCreated, ClientVotes, ExplanationPanel, FeatureEditor, RiskFormula, allFinite, toNumbers } from '../components/domain'
import { BarChart } from '../components/charts'
import { Banner, Card, ClassBadge, Empty, Icon, PageHeader, ProbBars, Segmented, Tabs } from '../components/ui'

export default function ThreatDetection() {
  const [tab, setTab] = useState('single')
  return (
    <>
      <PageHeader eyebrow="Detection" title="Threat Detection"
        subtitle="Score flow features with the federated ensemble. Each result includes per-client votes, an ensemble explanation and, for threats, a recorded alert." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'single', label: 'Single flow' }, { id: 'batch', label: 'Batch CSV analysis' }]} />
      {tab === 'single' ? <SingleFlow /> : <BatchCsv />}
    </>
  )
}

function SingleFlow() {
  const [mode, setMode] = useState('form')
  const [values, setValues] = useState([...SAMPLES.DDoS])
  const [text, setText] = useState(SAMPLES.DDoS.join(', '))
  const [strategy, setStrategy] = useState('weighted')
  const [record, setRecord] = useState(true)
  const [result, setResult] = useState(null)
  const fileRef = useRef()
  const act = useAction(async () => {
    const opts = { strategy, record_alert: record, client_explanations: false }
    if (mode === 'form') return api.post('/api/predict', { values: toNumbers(values), ...opts })
    if (mode === 'text') return api.post('/api/predict/text', { text, ...opts })
    const f = fileRef.current?.files?.[0]
    if (!f) throw new Error('Choose a file first')
    const form = new FormData(); form.append('file', f)
    return api.upload(`/api/predict/file?strategy=${strategy}&record_alert=${record}`, form)
  })
  const submit = async () => { const r = await act.run(); if (r) setResult(r) }
  const valid = mode !== 'form' || allFinite(values)

  return (
    <div className="grid g-side-main">
      <Card title="Input" subtitle="15 CICFlowMeter-style features">
        <Segmented value={mode} onChange={setMode} options={[{ value: 'form', label: 'Form' }, { value: 'text', label: 'Paste' }, { value: 'file', label: 'File' }]} />
        <div className="mt-16">
          {mode === 'form' && <FeatureEditor values={values} onChange={setValues} compact />}
          {mode === 'text' && (
            <>
              <label className="label" htmlFor="paste">Comma- or space-separated values in feature order</label>
              <textarea id="paste" className="textarea" rows={5} value={text} onChange={(e) => setText(e.target.value)} />
              <div className="tiny faint mt-8">Order: {FEATURES.join(', ')}</div>
            </>
          )}
          {mode === 'file' && (
            <>
              <label className="label" htmlFor="upl">Text file containing the 15 values</label>
              <input id="upl" ref={fileRef} type="file" accept=".txt,.csv" className="input" style={{ paddingTop: 5 }} />
            </>
          )}
        </div>
        <div className="divider" />
        <div className="row-between">
          <div className="field" style={{ width: 180 }}>
            <label className="label" htmlFor="strat">Aggregation</label>
            <select id="strat" className="select" value={strategy} onChange={(e) => setStrategy(e.target.value)}>
              {Object.entries(STRATEGY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </div>
          <label className="checkbox"><input type="checkbox" checked={record} onChange={(e) => setRecord(e.target.checked)} />Record alert for threats</label>
        </div>
        <button className="btn btn-primary mt-16" style={{ width: '100%' }} disabled={act.pending || !valid} onClick={submit}>
          {act.pending ? <><span className="spinner" style={{ width: 14, height: 14 }} />Analysing…</> : <><Icon name="target" size={15} />Analyse flow</>}
        </button>
        {!valid && <div className="tiny mt-8" style={{ color: 'var(--amber)' }}>All 15 values must be numbers.</div>}
        {act.error && <div className="mt-12"><Banner kind="error">{act.error.message}</Banner></div>}
      </Card>

      <div className="stack">
        {!result ? (
          <Card><Empty title="No analysis yet" icon="target">Load a reference flow or enter features, then select “Analyse flow”. Explanations take about half a second.</Empty></Card>
        ) : (
          <>
            <Card>
              <div className="row-between">
                <div>
                  <div className="small muted">Ensemble decision ({STRATEGY_LABEL[result.aggregation.strategy]}, {result.aggregation.n_active} clients)</div>
                  <div className="row mt-8" style={{ gap: 12 }}>
                    <span style={{ fontSize: 24, fontWeight: 700 }}>{result.predicted_class}</span>
                    <span className="num" style={{ fontSize: 18, color: 'var(--text-2)' }}>{fmt.pct(result.confidence, 2)}</span>
                  </div>
                </div>
                <div className="right small">
                  <div className="muted">Client agreement</div>
                  <div style={{ fontSize: 20, fontWeight: 700 }}>{fmt.pct(result.aggregation.client_agreement, 0)}</div>
                </div>
              </div>
              <div className="mt-16"><ProbBars probs={result.class_probabilities} order={CLASSES} highlight={result.predicted_class} /></div>
              <div className="mt-16"><AlertCreated alert={result.alert} /></div>
              {result.alert?.risk && (
                <div className="tiny faint mt-8">
                  Risk {result.alert.risk_score} = <RiskFormula risk={result.alert.risk} />
                  {result.alert.needs_review && <> · <span style={{ color: 'var(--amber)' }}>flagged for analyst review: {result.alert.risk.review_reasons.join(', ')}</span></>}
                </div>
              )}
            </Card>
            <Card title="Explanation" subtitle="Feature contributions to the displayed ensemble probability">
              <ExplanationPanel explanation={result.explanation} />
              {result.heuristic_indicators?.length > 0 && (
                <div className="mt-16">
                  <div className="hr-label">Rule-of-thumb traffic indicators (static thresholds, not model reasoning)</div>
                  <div className="row">{result.heuristic_indicators.map(h => <span className="badge" key={h}>{h}</span>)}</div>
                </div>
              )}
            </Card>
            <Card title="Client votes" subtitle={`Dissenting clients: ${result.aggregation.dissenting_clients.length ? result.aggregation.dissenting_clients.join(', ') : 'none'}`}>
              <ClientVotes clients={result.client_predictions} ensembleClass={result.predicted_class} />
            </Card>
          </>
        )}
      </div>
    </div>
  )
}

function BatchCsv() {
  const fileRef = useRef()
  const [record, setRecord] = useState(false)
  const [res, setRes] = useState(null)
  const act = useAction(async () => {
    const f = fileRef.current?.files?.[0]
    if (!f) throw new Error('Choose a CSV file first')
    const form = new FormData(); form.append('file', f)
    return api.upload(`/api/monitoring/csv?record_alerts=${record}`, form)
  })
  const ev = res?.evaluation
  return (
    <div className="grid g-side-main">
      <Card title="Upload flows" subtitle="CSV with the 15 feature columns; an optional Label / Attack_Type column enables evaluation">
        <input ref={fileRef} type="file" accept=".csv" className="input" style={{ paddingTop: 5 }} aria-label="CSV file" />
        <label className="checkbox mt-12"><input type="checkbox" checked={record} onChange={(e) => setRecord(e.target.checked)} />Create alerts for detected threats (max 200)</label>
        <button className="btn btn-primary mt-16" style={{ width: '100%' }} disabled={act.pending} onClick={async () => { const r = await act.run(); if (r) setRes(r) }}>
          {act.pending ? 'Analysing…' : <><Icon name="upload" size={15} />Analyse CSV</>}
        </button>
        {act.error && <div className="mt-12"><Banner kind="error">{act.error.message}</Banner></div>}
        <div className="tiny faint mt-12">Try <span className="mono">attack_examples.txt</span> or <span className="mono">dataset_tools/dataset.csv</span> from the repository. The local dataset is largely template-generated; see Research → Dataset validation.</div>
      </Card>
      <div className="stack">
        {!res ? <Card><Empty title="No file analysed" icon="upload" /></Card> : (
          <>
            <div className="grid g-4">
              <div className="card stat"><div className="stat-label">Rows scored</div><div className="stat-value">{res.rows_scored}</div><div className="stat-meta">{res.rows_invalid} invalid skipped</div></div>
              <div className="card stat"><div className="stat-label">Alerts created</div><div className="stat-value">{res.alerts_created}</div></div>
              <div className="card stat"><div className="stat-label">Accuracy (labelled)</div><div className="stat-value">{ev ? fmt.pct(ev.accuracy) : '—'}</div></div>
              <div className="card stat"><div className="stat-label">Macro-F1 (labelled)</div><div className="stat-value">{ev ? ev.macro_f1.toFixed(3) : '—'}</div></div>
            </div>
            <Card title="Predicted class distribution">
              <BarChart labelWidth={110} data={CLASSES.map(c => ({ label: c, value: res.class_counts[c] || 0, color: `var(--class-${{ 'Normal Traffic': 'normal', DoS: 'dos', 'Port Scanning': 'scan', DDoS: 'ddos' }[c]})` }))} />
            </Card>
            {ev && (
              <Card title="Per-class results" subtitle={`Against label column "${ev.label_column}"`}>
                <table className="tbl">
                  <thead><tr><th>Class</th><th className="num">Precision</th><th className="num">Recall</th><th className="num">F1</th><th className="num">FPR</th><th className="num">Support</th></tr></thead>
                  <tbody>{CLASSES.map(c => { const p = ev.per_class[c]; return (
                    <tr key={c}><td><ClassBadge cls={c} /></td><td className="num">{p.precision.toFixed(3)}</td><td className="num">{p.recall.toFixed(3)}</td><td className="num">{p.f1.toFixed(3)}</td><td className="num">{p.false_positive_rate.toFixed(3)}</td><td className="num">{p.support}</td></tr>) })}</tbody>
                </table>
              </Card>
            )}
            <Card title="Row predictions" subtitle={res.truncated ? 'First 2000 rows shown' : undefined}>
              <div className="table-wrap scroll-y">
                <table className="tbl">
                  <thead><tr><th className="num">Row</th><th>Predicted</th><th className="num">Confidence</th><th className="num">Client agreement</th></tr></thead>
                  <tbody>{res.predictions.slice(0, 300).map(r => (
                    <tr key={r.row}><td className="num">{r.row}</td><td><ClassBadge cls={r.predicted_class} /></td><td className="num">{fmt.pct(r.confidence, 2)}</td><td className="num">{fmt.pct(r.client_agreement, 0)}</td></tr>))}</tbody>
                </table>
              </div>
            </Card>
          </>
        )}
      </div>
    </div>
  )
}

