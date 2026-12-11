import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { CLASSES, CLASS_COLOR, STRATEGY_LABEL, api, fmt, useAction, useApi } from '../api'
import { ColumnChart, TipBody } from '../components/charts'
import { ClientVotes, ExplanationPanel, RiskFormula } from '../components/domain'
import { Async, Banner, Card, ClassBadge, Empty, Icon, PageHeader, ProbBars, Segmented, SeverityBadge } from '../components/ui'

const SEV_COLOR = { critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--amber)', low: 'var(--text-3)', none: 'var(--surface-3)' }

export default function AttackLab() {
  const cat = useApi('/api/scenarios')
  return (
    <>
      <PageHeader eyebrow="Detection" title="Attack Scenario Lab"
        subtitle="Replay deterministic synthetic attack scenarios through the real federated pipeline and watch detection, client consensus, risk and explanations event by event." />
      <Banner kind="sim" title="Synthetic scenarios, no traffic generated.">
        Each event is a feature vector derived from a reference flow (attack_examples.txt), scaled by intensity and given seeded ±3% jitter. Nothing is sent on the network. Alerts created here are stored as <span className="mono">scenario_lab</span> and flagged SIMULATED, separate from real packet monitoring.
      </Banner>
      <div className="mt-16">
        <Async state={cat}>{(c) => <Lab catalog={c} />}</Async>
      </div>
    </>
  )
}

function Lab({ catalog }) {
  const [scenario, setScenario] = useState('multi_stage')
  const [intensity, setIntensity] = useState('medium')
  const [profile, setProfile] = useState(0)
  const [strategy, setStrategy] = useState('weighted')
  const [recordAlerts, setRecordAlerts] = useState(true)
  const [speed, setSpeed] = useState(2)
  const [run, setRun] = useState(null)        // summary
  const [events, setEvents] = useState([])
  const [status, setStatus] = useState('idle') // idle | running | paused | done
  const [sel, setSel] = useState(null)
  const [error, setError] = useState(null)
  const busy = useRef(false)

  const create = useAction(() => api.post('/api/scenarios/runs', { scenario, intensity, profile, strategy, record_alerts: recordAlerts, seed: 7 }))
  const start = async () => {
    const r = await create.run()
    if (r) { setRun(r); setEvents([]); setSel(null); setStatus('running'); setError(null) }
  }
  const reset = () => { if (run) api.del(`/api/scenarios/runs/${run.run_id}`).catch(() => {}); setRun(null); setEvents([]); setSel(null); setStatus('idle') }

  useEffect(() => {
    if (status !== 'running' || !run) return
    const id = setInterval(async () => {
      if (busy.current) return
      busy.current = true
      try {
        const r = await api.post(`/api/scenarios/runs/${run.run_id}/step`, { count: 1 })
        setEvents(ev => [...ev, ...r.new_events])
        setRun(r.summary)
        if (r.new_events.length) setSel(s => (s == null || s === r.new_events[0].index - 1 ? r.new_events[0].index : s))
        if (r.summary.done) setStatus('done')
      } catch (e) { setError(e); setStatus('paused') } finally { busy.current = false }
    }, 1000 / speed)
    return () => clearInterval(id)
  }, [status, run?.run_id, speed]) // eslint-disable-line react-hooks/exhaustive-deps

  const sc = catalog.scenarios.find(s => s.id === scenario)
  const cur = sel != null ? events.find(e => e.index === sel) : null
  const locked = status === 'running' || status === 'paused'

  return (
    <div className="grid g-side-main">
      <div className="stack">
        <Card title="Scenario">
          <div className="stack" style={{ gap: 8 }}>
            {catalog.scenarios.map(s => (
              <button key={s.id} type="button" disabled={locked} onClick={() => setScenario(s.id)}
                className="client-card" style={{ borderColor: scenario === s.id ? 'var(--cyan)' : undefined, cursor: locked ? 'not-allowed' : 'pointer' }}>
                <div className="row-between"><b>{s.name}</b><span className="row" style={{ gap: 6 }}>{s.composed && <span className="badge badge-info" title={catalog.composed_note}>composed</span>}<span className="tiny faint">{s.n_events} events</span></span></div>
                <div className="tiny muted mt-8">{s.description}</div>
                <div className="row mt-8" style={{ gap: 4 }}>{s.phases.map(p => <span key={p.phase} className="badge" title={`${p.events} events`}><span className="dot" style={{ background: CLASS_COLOR[p.expected_class] }} />{p.phase}</span>)}</div>
              </button>
            ))}
          </div>
          {sc?.composed && (
            <div className="banner banner-info mt-12"><div><strong>Composed simulation.</strong> {catalog.composed_note} Sequence: {sc.phases.map(p => p.expected_class).join(' → ')}.</div></div>
          )}
          <div className="divider" />
          <div className="field"><span className="label">Intensity (scales {catalog.rate_features.join(', ')})</span>
            <Segmented value={intensity} onChange={(v) => !locked && setIntensity(v)} options={Object.entries(catalog.intensities).map(([k, v]) => ({ value: k, label: `${k} ×${v}` }))} /></div>
          <div className="grid g-2 mt-12">
            <div className="field"><label className="label" htmlFor="prof">Feature profile</label>
              <select id="prof" className="select" disabled={locked} value={profile} onChange={(e) => setProfile(Number(e.target.value))}>
                {[...Array(10).keys()].map(i => <option key={i} value={i}>Reference flow #{i + 1}</option>)}</select></div>
            <div className="field"><label className="label" htmlFor="lstrat">Aggregation</label>
              <select id="lstrat" className="select" disabled={locked} value={strategy} onChange={(e) => setStrategy(e.target.value)}>
                {Object.entries(STRATEGY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
          </div>
          <div className="field mt-12"><label className="label" htmlFor="spd">Playback speed: {speed} events/s</label>
            <input id="spd" type="range" min={0.5} max={8} step={0.5} value={speed} onChange={(e) => setSpeed(Number(e.target.value))} /></div>
          <label className="checkbox mt-8"><input type="checkbox" disabled={locked} checked={recordAlerts} onChange={(e) => setRecordAlerts(e.target.checked)} />Record alerts (flagged SIMULATED)</label>
          <div className="row mt-16">
            {status === 'idle' || status === 'done'
              ? <button className="btn btn-primary" disabled={create.pending} onClick={start}><Icon name="play" size={13} />{status === 'done' ? 'Run again' : 'Start'}</button>
              : status === 'running'
                ? <button className="btn" onClick={() => setStatus('paused')}><Icon name="stop" size={12} />Pause</button>
                : <button className="btn btn-primary" onClick={() => setStatus('running')}><Icon name="play" size={13} />Resume</button>}
            <button className="btn btn-ghost" disabled={!run} onClick={reset}><Icon name="refresh" size={13} />Reset</button>
          </div>
          {(create.error || error) && <div className="mt-8"><Banner kind="error">{(create.error || error).message}</Banner></div>}
        </Card>
      </div>

      <div className="stack">
        {!run ? <Card><Empty title="Choose a scenario and press Start" icon="play">Events are scored one at a time; pause, resume or reset at any point. Select an event in the timeline to inspect it.</Empty></Card> : (
          <>
            <div className="grid g-5">
              <div className="card stat"><div className="stat-label">Progress</div><div className="stat-value">{run.processed}/{run.total_events}</div><div className="stat-meta">{status}</div></div>
              <div className="card stat"><div className="stat-label">Matches scenario label</div><div className="stat-value">{fmt.pct(run.accuracy_vs_expected, 0)}</div><div className="stat-meta">expected vs predicted</div></div>
              <div className="card stat"><div className="stat-label">Alerts created</div><div className="stat-value">{run.alerts_created}</div></div>
              <div className="card stat"><div className="stat-label">Max risk</div><div className="stat-value">{run.max_risk.toFixed(1)}</div></div>
              <div className="card stat"><div className="stat-label">Mean prediction latency</div><div className="stat-value">{run.mean_prediction_ms ? `${run.mean_prediction_ms.toFixed(1)} ms` : '—'}</div><div className="stat-meta">8 clients + aggregation</div></div>
            </div>
            <Card title="Timeline" subtitle="Top row: what the scenario was designed to contain (expected). Bottom row: what the federated model actually predicted. Click an event to inspect it."
              actions={<span className="badge badge-sim" title="No packets are generated or captured">Data origin: SYNTHETIC</span>}>
              <Timeline expected={run.expected_timeline} events={events} sel={sel} onSelect={setSel} />
            </Card>
            <div className="stack">
              <Card title="Detection by phase" bodyClass="table-wrap">
                <table className="tbl">
                  <thead><tr><th>Phase</th><th>Expected</th><th className="num">Correct</th><th className="num">1st hit</th><th className="num">Time to detect (pipeline)</th></tr></thead>
                  <tbody>{run.phases.map(p => (
                    <tr key={p.phase}><td>{p.phase}</td><td><ClassBadge cls={p.expected_class} /></td><td className="num">{p.correct}/{p.processed}</td>
                      <td className="num">{p.first_detection_offset == null ? '—' : `event ${p.first_detection_offset + 1}`}</td>
                      <td className="num">{p.pipeline_ms_to_first_detection == null ? '—' : `${p.pipeline_ms_to_first_detection.toFixed(1)} ms`}</td></tr>))}</tbody>
                </table>
                <div className="tiny faint mt-8">“Time to detect” sums model scoring time from the phase's first event to its first correct detection; it excludes playback delay.</div>
              </Card>
              <Card title="Risk per event" subtitle="Rule-based: base (severity × confidence) + bounded, time-decayed recurrence from the same synthetic source. 0 for Normal predictions">
                {events.length ? <ColumnChart height={170} data={events.map(e => ({ label: `#${e.index}`, value: e.risk_score, color: SEV_COLOR[e.severity], e }))}
                  tooltip={(d) => <TipBody title={`Event #${d.e.index} · ${d.e.phase}`} rows={[['Risk', d.value.toFixed(1)], ['Severity', d.e.severity], ['Predicted', d.e.predicted_class]]} />} /> : <Empty title="No events yet" />}
              </Card>
            </div>
            {cur && <EventDetail runId={run.run_id} ev={cur} onExplained={(e) => setEvents(evs => evs.map(x => x.index === cur.index ? { ...x, explanation: e } : x))} />}
          </>
        )}
      </div>
    </div>
  )
}

function Timeline({ expected, events, sel, onSelect }) {
  const byIdx = Object.fromEntries(events.map(e => [e.index, e]))
  return (
    <div>
      <div style={{ display: 'grid', gridTemplateColumns: `90px repeat(${expected.length}, minmax(10px, 1fr))`, gap: 2, alignItems: 'center' }}>
        <span className="tiny muted" title="Class the scenario was designed to contain">Scenario design</span>
        {expected.map(x => <span key={x.index} title={`#${x.index} ${x.phase}: ${x.expected_class}`} style={{ height: 14, borderRadius: 3, background: CLASS_COLOR[x.expected_class], opacity: 0.55 }} />)}
        <span className="tiny muted" title="Class returned by the federated ensemble">Model output</span>
        {expected.map(x => {
          const e = byIdx[x.index]
          return (
            <button key={x.index} type="button" onClick={() => e && onSelect(x.index)} disabled={!e} aria-label={`Event ${x.index}`}
              title={e ? `#${x.index}: ${e.predicted_class} (${fmt.pct(e.confidence, 1)})${e.correct ? '' : ' MISMATCH'}` : 'pending'}
              style={{ height: 26, borderRadius: 4, border: sel === x.index ? '2px solid var(--text)' : e && !e.correct ? '2px solid var(--amber)' : '1px solid var(--border)',
                background: e ? CLASS_COLOR[e.predicted_class] : 'var(--surface-2)', cursor: e ? 'pointer' : 'default', padding: 0 }} />
          )
        })}
      </div>
      <div className="row-between mt-12">
        <div className="legend">{CLASSES.map(c => <span key={c}><i style={{ background: CLASS_COLOR[c] }} />{c}</span>)}</div>
        <span className="tiny faint">amber outline = prediction differs from the scenario label</span>
      </div>
    </div>
  )
}

function EventDetail({ runId, ev, onExplained }) {
  const act = useAction(() => api.post(`/api/scenarios/runs/${runId}/events/${ev.index}/explain`))
  return (
    <div className="grid g-2">
      <Card title={`Event #${ev.index} · ${ev.phase}`} subtitle={`Synthetic source ${ev.synthetic_source} · reference flow row ${ev.reference_row}`}
        actions={ev.alert_id ? <Link className="btn btn-sm" to={`/hunt?alert=${ev.alert_id}`}>Investigate alert #{ev.alert_id}</Link> : null}>
        <div className="row" style={{ marginBottom: 8 }}><span className="badge badge-sim">SYNTHETIC input</span><span className="tiny faint">not captured traffic; real packet monitoring lives in <Link to="/monitoring">Live Monitoring</Link></span></div>
        <div className="row"><span className="small muted">Expected (scenario)</span><ClassBadge cls={ev.expected_class} /><span className="small muted">Predicted (model)</span><ClassBadge cls={ev.predicted_class} />
          {ev.correct ? <span className="badge badge-good">match</span> : <span className="badge badge-medium">mismatch</span>}</div>
        <div className="mt-12"><ProbBars probs={ev.class_probabilities} order={CLASSES} highlight={ev.predicted_class} /></div>
        <dl className="kv small mt-12">
          <dt>Risk</dt><dd><SeverityBadge severity={ev.severity} /> {ev.risk_score.toFixed(1)}</dd>
          <dt>Risk breakdown</dt><dd className="small"><RiskFormula risk={{ components: ev.risk_components }} /></dd>
          <dt>Prediction latency</dt><dd className="num">{ev.prediction_ms.toFixed(2)} ms</dd>
          <dt>Client agreement</dt><dd className="num">{fmt.pct(ev.client_agreement, 0)}{ev.dissenting_clients.length ? ` · dissent: ${ev.dissenting_clients.join(', ')}` : ''}</dd>
          <dt>Mean JS divergence</dt><dd className="num">{ev.mean_js_divergence.toExponential(2)}</dd>
        </dl>
        <div className="hr-label mt-12">Client predictions</div>
        <ClientVotes clients={ev.client_predictions} ensembleClass={ev.predicted_class} />
      </Card>
      <Card title="Explanation" subtitle="Computed on demand (about 0.5 s) to keep playback fast">
        {ev.explanation ? <>
          <ExplanationPanel explanation={ev.explanation} maxRows={8} />
          <div className="tiny faint mt-8">Explanation latency: {ev.explanation.explanation_ms.toFixed(0)} ms (separate from the {ev.prediction_ms.toFixed(1)} ms prediction).</div>
        </> : (
          <Empty title="No explanation computed for this event" icon="brain">
            <button className="btn btn-primary btn-sm mt-8" disabled={act.pending} onClick={async () => { const e = await act.run(); if (e) onExplained(e) }}>{act.pending ? 'Computing…' : 'Explain this event'}</button>
            {act.error && <div className="mt-8"><Banner kind="error">{act.error.message}</Banner></div>}
          </Empty>
        )}
      </Card>
    </div>
  )
}
