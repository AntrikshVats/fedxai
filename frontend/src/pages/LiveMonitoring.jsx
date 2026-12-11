import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { CLASSES, CLASS_COLOR, api, fmt, useAction, useApi } from '../api'
import { BarChart } from '../components/charts'
import { Banner, Card, ClassBadge, Empty, Icon, PageHeader, SeverityBadge, SimBadge, Tabs } from '../components/ui'

export default function LiveMonitoring() {
  const all = useApi('/api/monitoring/status', { interval: 2000 })
  const sessions = all.data?.sessions || []
  const [sel, setSel] = useState(null)
  const [tab, setTab] = useState('replay')
  useEffect(() => {
    if (!sel && sessions.length) setSel((sessions.find(s => s.is_active) || sessions[sessions.length - 1]).session_id)
  }, [sessions.length]) // eslint-disable-line react-hooks/exhaustive-deps
  const cur = sessions.find(s => s.session_id === sel)

  return (
    <>
      <PageHeader eyebrow="Operations" title="Live Monitoring"
        subtitle="Monitoring sessions receive flow features from the network agent (live capture) or from an explicitly simulated dataset replay. Every event is scored by the real federated pipeline." />
      <div className="grid g-side-main">
        <div className="stack">
          <Card title="Start a source">
            <Tabs value={tab} onChange={setTab} tabs={[{ id: 'replay', label: 'Dataset replay' }, { id: 'live', label: 'Live agent' }]} />
            {tab === 'replay' ? <ReplayForm onStarted={(id) => { setSel(id); all.reload() }} /> : <LiveAgent onStarted={(id) => { setSel(id); all.reload() }} sessions={sessions} />}
          </Card>
          <Card title="Sessions" subtitle="Since API start">
            {sessions.length === 0 ? <div className="small muted">No sessions yet.</div> : (
              <table className="tbl"><tbody>{[...sessions].reverse().map(s => (
                <tr key={s.session_id} className={`clickable ${sel === s.session_id ? 'selected' : ''}`} onClick={() => setSel(s.session_id)}>
                  <td><div className="row" style={{ gap: 6 }}><SimBadge simulated={s.simulated} label={s.mode} />{s.is_active && <span className="badge badge-good">active</span>}</div>
                    <div className="tiny faint mono ellipsis" style={{ maxWidth: 220 }}>{s.interface}</div></td>
                  <td className="num small">{s.event_count} ev</td>
                </tr>))}</tbody></table>
            )}
          </Card>
        </div>
        {cur ? <SessionView s={cur} onStop={() => all.reload()} /> : <Card><Empty title="No session selected" icon="activity">Start a dataset replay (simulated) or run the network agent to stream genuine traffic.</Empty></Card>}
      </div>
    </>
  )
}

function ReplayForm({ onStarted }) {
  const [dataset, setDataset] = useState('local_dataset')
  const [rate, setRate] = useState(2)
  const [limit, setLimit] = useState(60)
  const [explain, setExplain] = useState('none')
  const act = useAction(() => api.post('/api/monitoring/replay/start', { dataset, rate_per_s: rate, limit: limit || null, shuffle: true, explain }))
  return (
    <>
      <Banner kind="sim" title="Simulated source.">Rows from a stored dataset are streamed through the real pipeline. This is not network traffic; alerts are flagged as simulated.</Banner>
      <div className="grid g-3 mt-12">
        <div className="field"><label className="label" htmlFor="rd">Dataset</label>
          <select id="rd" className="select" value={dataset} onChange={(e) => setDataset(e.target.value)}><option value="local_dataset">local_dataset</option><option value="attack_examples">attack_examples</option></select></div>
        <div className="field"><label className="label" htmlFor="rr">Rate / s</label><input id="rr" className="input" type="number" min={0.5} max={20} step={0.5} value={rate} onChange={(e) => setRate(Number(e.target.value))} /></div>
        <div className="field"><label className="label" htmlFor="rl">Rows</label><input id="rl" className="input" type="number" min={1} max={5000} value={limit} onChange={(e) => setLimit(Number(e.target.value))} /></div>
      </div>
      <div className="field mt-12"><label className="label" htmlFor="rex">Explanations at ingest</label>
        <select id="rex" className="select" value={explain} onChange={(e) => setExplain(e.target.value)}>
          <option value="none">On demand only (fast; explain from the alert)</option>
          <option value="threats">Threats only (~0.5 s per threat)</option>
          <option value="always">Every event (slow)</option>
        </select></div>
      <button className="btn btn-primary mt-12" style={{ width: '100%' }} disabled={act.pending} onClick={async () => { const r = await act.run(); if (r) onStarted(r.session_id) }}>
        <Icon name="play" size={14} />Start simulated replay
      </button>
      {act.error && <div className="mt-8"><Banner kind="error">{act.error.message}</Banner></div>}
    </>
  )
}

function LiveAgent({ onStarted, sessions }) {
  const ifs = useApi('/api/monitoring/interfaces')
  const [iface, setIface] = useState('')
  useEffect(() => { if (ifs.data?.interfaces?.length && !iface) setIface(ifs.data.interfaces.includes('lo0') ? 'lo0' : ifs.data.interfaces[0]) }, [ifs.data]) // eslint-disable-line react-hooks/exhaustive-deps
  const act = useAction(() => api.post(`/api/monitoring/start?interface=${encodeURIComponent(iface)}`))
  const live = sessions.filter(s => s.mode !== 'replay' && s.is_active)
  return (
    <>
      <div className="small muted">Packet capture needs root, so it runs in the network agent, not in the API. Run in a second terminal:</div>
      <pre className="mono small mt-8" style={{ background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, padding: 10, overflowX: 'auto' }}>{`cd network_agent
sudo ../backend/venv/bin/python sniffer.py`}</pre>
      <div className="tiny faint mt-8">Set NETWORK_INTERFACE in network_agent/config.py (e.g. "lo0" for local demo traffic). The agent creates or joins a live session automatically; DEMO_SCRIPTED_MODE (off by default) sends template events marked SIMULATED.</div>
      <div className="row mt-12" style={{ flexWrap: 'nowrap' }}>
        <select className="select" value={iface} onChange={(e) => setIface(e.target.value)} aria-label="Interface">{(ifs.data?.interfaces || []).map(i => <option key={i}>{i}</option>)}</select>
        <button className="btn" disabled={!iface || act.pending} onClick={async () => { const r = await act.run(); if (r) onStarted(r.session_id) }}>Open session</button>
      </div>
      {act.error && <div className="mt-8"><Banner kind="error">{act.error.message}</Banner></div>}
      <div className="small mt-12">{live.length === 0 ? <span className="muted">No live session active.</span> : live.map(s => (
        <div key={s.session_id} className="row" style={{ gap: 6 }}>{s.agent_connected ? <span className="badge badge-good">agent connected</span> : <span className="badge badge-medium">waiting for agent</span>}<span className="mono tiny">{s.interface}</span></div>))}</div>
    </>
  )
}

function SessionView({ s, onStop }) {
  const preds = useApi(`/api/monitoring/predictions?session_id=${encodeURIComponent(s.session_id)}&limit=100`, { interval: s.is_active ? 2000 : 0, deps: [s.session_id] })
  const stop = useAction(() => api.post(`/api/monitoring/stop?session_id=${encodeURIComponent(s.session_id)}`))
  const items = [...(preds.data?.predictions || [])].reverse()
  return (
    <div className="stack">
      {s.simulated && <Banner kind="sim" title={`SIMULATED session (${s.mode}).`}>Inputs are {s.mode === 'replay' ? 'stored dataset rows' : 'hardcoded demo templates'}, not measured network traffic. Predictions and explanations come from the real models.</Banner>}
      <div className="grid g-5">
        <div className="card stat"><div className="stat-label">Status</div><div className="row mt-8">{s.is_active ? <span className="badge badge-good">active</span> : <span className="badge">stopped</span>}<SimBadge simulated={s.simulated} label={s.mode} /></div></div>
        <div className="card stat"><div className="stat-label">Events scored</div><div className="stat-value">{s.event_count}</div><div className="stat-meta">{s.events_last_minute}/min</div></div>
        <div className="card stat"><div className="stat-label">Threats</div><div className="stat-value" style={{ color: s.threat_count ? 'var(--red)' : undefined }}>{s.threat_count}</div></div>
        <div className="card stat"><div className="stat-label">{s.mode === 'replay' ? 'Replay progress' : 'Packets'}</div><div className="stat-value">{s.mode === 'replay' ? `${s.replay?.position ?? 0}/${s.replay?.total_rows ?? 0}` : s.packet_count}</div></div>
        <div className="card stat"><div className="stat-label">{s.mode === 'replay' ? 'Accuracy vs labels' : 'Uptime'}</div><div className="stat-value">{s.mode === 'replay' ? fmt.pct(s.replay?.observed_accuracy) : fmt.dur(s.uptime_seconds)}</div>
          {s.mode === 'replay' && <div className="stat-meta">{s.replay?.labelled_events ?? 0} labelled events</div>}</div>
      </div>
      <div className="grid g-main-side">
        <Card title="Event stream" subtitle="Newest first" actions={s.is_active && <button className="btn btn-sm btn-danger" disabled={stop.pending} onClick={async () => { if (await stop.run()) onStop() }}><Icon name="stop" size={12} />Stop</button>}>
          {items.length === 0 ? <Empty title="Waiting for events…" /> : (
            <div className="table-wrap scroll-y" style={{ maxHeight: 520 }}>
              <table className="tbl">
                <thead><tr><th>Time</th><th>Prediction</th>{s.mode === 'replay' && <th>Dataset label</th>}<th className="num">Conf.</th><th className="num">Agree</th><th className="num">Latency</th><th>Alert</th><th>Flow</th></tr></thead>
                <tbody>{items.map((p, i) => (
                  <tr key={i}>
                    <td className="small muted nowrap">{fmt.clock(p.timestamp)}</td>
                    <td>{p.error ? <span className="badge badge-critical">error</span> : <ClassBadge cls={p.predicted_class} />}</td>
                    {s.mode === 'replay' && <td className="small nowrap" style={{ color: p.true_label === p.predicted_class ? 'var(--text-2)' : 'var(--amber)' }}>{p.true_label}</td>}
                    <td className="num">{fmt.pct(p.confidence, 1)}</td>
                    <td className="num">{p.client_agreement != null ? fmt.pct(p.client_agreement, 0) : '—'}</td>
                    <td className="num small" title={p.explanation_ms ? `explanation ${p.explanation_ms.toFixed(0)} ms` : 'explanation on demand'}>{p.prediction_ms != null ? `${p.prediction_ms.toFixed(1)} ms` : '—'}</td>
                    <td className="nowrap">{p.alert_id ? <span className="row" style={{ gap: 4, flexWrap: 'nowrap' }}><SeverityBadge severity={p.severity} /><Link to={`/hunt?alert=${p.alert_id}`} className="small">#{p.alert_id}</Link></span> : <span className="faint">—</span>}</td>
                    <td className="small mono ellipsis" style={{ maxWidth: 260 }} title={p.flow_info || p.error}>{p.flow_info || p.error}</td>
                  </tr>))}</tbody>
              </table>
            </div>
          )}
        </Card>
        <Card title="Predicted classes" subtitle="This session">
          {s.event_count === 0 ? <Empty title="No events" /> :
            <BarChart labelWidth={110} data={CLASSES.map(c => ({ label: c, value: s.class_counts[c] || 0, color: CLASS_COLOR[c] }))} />}
        </Card>
      </div>
    </div>
  )
}
