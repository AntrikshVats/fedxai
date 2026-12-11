import { useEffect, useState } from 'react'
import { STRATEGY_LABEL, api, fmt, useAction, useApi } from '../api'
import { BarChart } from '../components/charts'
import { Async, Banner, Card, Icon, PageHeader, StatusBadge } from '../components/ui'

export default function FederatedNetwork() {
  const health = useApi('/api/trust/clients')
  const val = useApi('/api/models/validation')
  return (
    <>
      <PageHeader eyebrow="Federation" title="Federated Network"
        subtitle="Topology, availability and aggregation weights of the eight federated clients. Clients are independent XGBoost models; the server aggregates their class probabilities (soft voting), not their parameters." />
      <div className="stack">
        <Async state={health} label="Measuring clients…">
          {(h) => (
            <div className="grid g-main-side">
              <Card title="Topology" subtitle="Edge width ∝ aggregation weight · amber = health rule fired">
                <Topology clients={h.clients} />
              </Card>
              <Card title="Clients">
                <table className="tbl">
                  <thead><tr><th>Client</th><th>Status</th><th className="num">Weight</th><th className="num">Latency</th></tr></thead>
                  <tbody>{h.clients.map(c => (
                    <tr key={c.client_id}><td>Client {c.client_id}</td><td><StatusBadge status={c.status} /></td><td className="num">{c.weight.toFixed(4)}</td><td className="num">{c.latency_ms_single_flow.toFixed(2)} ms</td></tr>))}</tbody>
                </table>
                <div className="tiny faint mt-8">Details and evidence: Trust Center → Client Trust Monitoring.</div>
              </Card>
            </div>
          )}
        </Async>
        <div className="grid g-2">
          <Async state={val}>{(v) => <WeightsEditor validation={v} onSaved={() => { val.reload(); health.reload() }} />}</Async>
          <DropoutEvaluator />
        </div>
      </div>
    </>
  )
}

function Topology({ clients }) {
  const W = 640, H = 300, cx = W / 2, cy = H / 2
  const n = clients.length
  const maxW = Math.max(...clients.map(c => c.weight))
  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: '100%', height: 'auto' }} role="img" aria-label="Federation topology">
      {clients.map((c, i) => {
        const a = (i / n) * Math.PI * 2 - Math.PI / 2
        const x = cx + Math.cos(a) * 230, y = cy + Math.sin(a) * 115
        const warn = c.flags.length > 0
        return (
          <g key={c.client_id}>
            <line x1={cx} y1={cy} x2={x} y2={y} stroke={warn ? 'var(--amber)' : 'var(--border-strong)'} strokeWidth={1 + 3 * (c.weight / maxW)} />
            <rect x={x - 46} y={y - 20} width={92} height={40} rx={7} fill="var(--surface-2)" stroke={warn ? 'var(--amber)' : 'var(--border-strong)'} />
            <text x={x} y={y - 3} textAnchor="middle" style={{ fill: 'var(--text)', fontSize: 12, fontWeight: 600 }}>Client {c.client_id}</text>
            <text x={x} y={y + 12} textAnchor="middle" style={{ fill: 'var(--text-2)', fontSize: 10.5 }}>w {c.weight.toFixed(3)} · {c.latency_ms_single_flow.toFixed(1)} ms</text>
          </g>
        )
      })}
      <rect x={cx - 70} y={cy - 26} width={140} height={52} rx={9} fill="var(--surface-3)" stroke="var(--cyan)" />
      <text x={cx} y={cy - 4} textAnchor="middle" style={{ fill: 'var(--text)', fontSize: 13, fontWeight: 700 }}>Aggregation server</text>
      <text x={cx} y={cy + 13} textAnchor="middle" style={{ fill: 'var(--text-2)', fontSize: 10.5 }}>probability soft voting</text>
    </svg>
  )
}

function WeightsEditor({ validation, onSaved }) {
  const [w, setW] = useState(validation.current_weights)
  const [msg, setMsg] = useState(null)
  useEffect(() => setW(validation.current_weights), [validation])
  const save = useAction((persist) => api.post('/api/models/weights', { weights: w, save_to_disk: persist }))
  const reset = useAction(() => api.del('/api/models/weights'))
  const sum = w.reduce((a, b) => a + Number(b || 0), 0)
  return (
    <Card title="Aggregation weights" subtitle={`Source: ${validation.weights_source}`}>
      <div className="stack" style={{ gap: 8 }}>
        {w.map((v, i) => (
          <div key={i} className="row" style={{ gap: 12 }}>
            <span className="small" style={{ width: 64 }}>Client {i}</span>
            <input type="range" min={0} max={0.5} step={0.001} value={v} aria-label={`Client ${i} weight`}
              onChange={(e) => { const n = [...w]; n[i] = Number(e.target.value); setW(n) }} style={{ flex: 1 }} />
            <span className="num small" style={{ width: 70, textAlign: 'right' }}>{sum > 0 ? fmt.pct(v / sum, 1) : '—'}</span>
          </div>
        ))}
      </div>
      <div className="tiny faint mt-8">Shares shown after normalisation (weights are normalised to sum to 1 on save). The original aggregation_weights.joblib is never modified.</div>
      <div className="row mt-16">
        <button className="btn btn-primary btn-sm" disabled={save.pending || sum <= 0} onClick={async () => { if (await save.run(false)) { setMsg('Applied in memory.'); onSaved() } }}>Apply</button>
        <button className="btn btn-sm" disabled={save.pending || sum <= 0} onClick={async () => { if (await save.run(true)) { setMsg('Applied and saved as override file.'); onSaved() } }}>Apply & persist override</button>
        <button className="btn btn-sm btn-ghost" disabled={reset.pending} onClick={async () => { if (await reset.run()) { setMsg('Original weights restored.'); onSaved() } }}>Restore original</button>
      </div>
      {msg && <div className="small mt-8" style={{ color: 'var(--emerald)' }}>{msg}</div>}
      {(save.error || reset.error) && <div className="mt-8"><Banner kind="error">{(save.error || reset.error).message}</Banner></div>}
    </Card>
  )
}

function DropoutEvaluator() {
  const [dataset, setDataset] = useState('attack_examples')
  const [strategy, setStrategy] = useState('weighted')
  const [rate, setRate] = useState(0.5)
  const [res, setRes] = useState(null)
  const act = useAction(() => api.post('/api/federation/evaluate', { dataset, strategy, dropout_rate: rate, trials: 30, seed: 42 }))
  return (
    <Card title="Client dropout simulation (production clients)" subtitle="Random unavailability, 30 seeded trials, evaluated on local labelled data">
      <Banner kind="sim">Simulated availability on frozen models; measures how the deployed ensemble degrades when clients are missing.</Banner>
      <div className="grid g-3 mt-12">
        <div className="field"><label className="label" htmlFor="dd">Dataset</label>
          <select id="dd" className="select" value={dataset} onChange={(e) => setDataset(e.target.value)}><option value="attack_examples">attack_examples</option><option value="local_dataset">local_dataset</option></select></div>
        <div className="field"><label className="label" htmlFor="ds">Strategy</label>
          <select id="ds" className="select" value={strategy} onChange={(e) => setStrategy(e.target.value)}>{Object.entries(STRATEGY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
        <div className="field"><label className="label" htmlFor="dr">Dropout rate: {Math.round(rate * 100)}%</label>
          <input id="dr" type="range" min={0} max={0.9} step={0.05} value={rate} onChange={(e) => setRate(Number(e.target.value))} /></div>
      </div>
      <button className="btn btn-primary btn-sm mt-12" disabled={act.pending} onClick={async () => { const r = await act.run(); if (r) setRes(r) }}>
        <Icon name="play" size={13} />{act.pending ? 'Running…' : 'Run 30 trials'}
      </button>
      {act.error && <div className="mt-8"><Banner kind="error">{act.error.message}</Banner></div>}
      {res && (
        <div className="mt-16">
          <div className="grid g-3">
            <div><div className="small muted">Accuracy</div><div className="num" style={{ fontSize: 18, fontWeight: 700 }}>{fmt.pct(res.summary.accuracy_mean, 2)} ± {fmt.pct(res.summary.accuracy_std, 2)}</div></div>
            <div><div className="small muted">Macro-F1</div><div className="num" style={{ fontSize: 18, fontWeight: 700 }}>{res.summary.macro_f1_mean.toFixed(4)}</div></div>
            <div><div className="small muted">Mean active clients</div><div className="num" style={{ fontSize: 18, fontWeight: 700 }}>{res.summary.mean_active_clients.toFixed(2)}</div></div>
          </div>
          <div className="mt-12">
            <BarChart labelWidth={70} max={1} format={(v) => v.toFixed(3)} data={res.trials.slice(0, 12).map((t, i) => ({ label: `Trial ${i + 1}`, value: t.macro_f1, clients: t.active_clients }))}
              tooltip={(t) => <div><div className="tt-title">{t.label}</div><div className="tt-row"><span>Macro-F1</span><b>{t.value.toFixed(4)}</b></div><div className="tt-row"><span>Clients</span><b>{t.clients.join(', ')}</b></div></div>} />
            <div className="tiny faint mt-8">First 12 trials shown. Production clients are near-identical (IID training), so dropout has little effect; see Research for heterogeneous clients.</div>
          </div>
        </div>
      )}
    </Card>
  )
}

