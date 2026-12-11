import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CLASSES, CLASS_COLOR, FEATURES, SAMPLES, fmt } from '../api'
import { Waterfall } from './charts'
import { Banner, ClassBadge, SeverityBadge } from './ui'

/* ------------------------------------------------------------ feature editor */
export function FeatureEditor({ values, onChange, baseline, compact = false }) {
  const set = (i, v) => { const next = [...values]; next[i] = v; onChange(next) }
  return (
    <div>
      <div className="row" style={{ marginBottom: 12 }}>
        <span className="small muted">Load reference flow:</span>
        {CLASSES.map(c => (
          <button key={c} className="btn btn-sm" onClick={() => onChange([...SAMPLES[c]])}>
            <span style={{ width: 8, height: 8, borderRadius: 2, background: CLASS_COLOR[c] }} />{c}
          </button>
        ))}
        <button className="btn btn-sm btn-ghost" onClick={() => onChange(FEATURES.map(() => 0))}>Clear</button>
      </div>
      <div className="feature-grid" style={compact ? { gridTemplateColumns: 'repeat(2, minmax(0,1fr))' } : undefined}>
        {FEATURES.map((f, i) => {
          const changed = baseline && Number(values[i]) !== Number(baseline[i])
          return (
            <div className={`field feature-field ${changed ? 'changed' : ''}`} key={f}>
              <label className="label" htmlFor={`f-${f}`}>
                <span>{f}</span>{changed && <span style={{ color: 'var(--amber)' }}>was {fmt.sig(baseline[i])}</span>}
              </label>
              <input id={`f-${f}`} className="input mono" type="number" step="any" value={values[i]}
                onChange={(e) => set(i, e.target.value === '' ? '' : e.target.value)} />
            </div>
          )
        })}
      </div>
      <div className="tiny faint mt-8">Reference flows are rows from attack_examples.txt (CICIDS2017-style). Units follow CICFlowMeter (times in µs, rates per second).</div>
    </div>
  )
}

export const toNumbers = (vals) => vals.map(v => (v === '' || v == null ? NaN : Number(v)))
export const allFinite = (vals) => toNumbers(vals).every(Number.isFinite)

/* ------------------------------------------------------------ explanation panel */
export function ExplanationPanel({ explanation, maxRows = 10 }) {
  if (!explanation) return null
  return (
    <div>
      <div className="row-between" style={{ marginBottom: 8 }}>
        <div className="small muted">
          Why the ensemble assigned <b style={{ color: 'var(--text)' }}>{fmt.pct(explanation.model_output, 2)}</b> to{' '}
          <b style={{ color: 'var(--text)' }}>{explanation.predicted_class}</b>
        </div>
        <span className="badge badge-info" title={explanation.exactness}>Ensemble SHAP · additivity error {explanation.additivity_max_error.toExponential(1)}</span>
      </div>
      <Waterfall base={explanation.base_value} output={explanation.model_output} contributions={explanation.contributions} maxRows={maxRows} />
      <ul className="mt-12 small" style={{ paddingLeft: 18, color: 'var(--text-2)' }}>
        {explanation.reasons.map((r, i) => <li key={i}>{r}</li>)}
      </ul>
      <div className="tiny faint mt-8">{explanation.method}. {explanation.exactness} Background: {explanation.background}.</div>
    </div>
  )
}

/* ------------------------------------------------------------ client votes */
export function ClientVotes({ clients, ensembleClass, onToggle }) {
  return (
    <div className="client-grid">
      {clients.map(c => {
        const dissent = c.active && c.predicted_class !== ensembleClass
        return (
          <button key={c.client_id} type="button" className={`client-card ${c.active ? '' : 'off'} ${dissent ? 'dissent' : ''}`}
            onClick={onToggle ? () => onToggle(c.client_id) : undefined} title={onToggle ? 'Toggle client availability' : undefined}
            aria-pressed={onToggle ? c.active : undefined}>
            <div className="row-between">
              <b>Client {c.client_id}</b>
              <span className="tiny faint">{c.active ? `w ${c.weight.toFixed(3)}` : 'unavailable'}</span>
            </div>
            <div className="mt-8"><ClassBadge cls={c.predicted_class} /></div>
            <div className="row-between mt-8 tiny">
              <span className="muted">confidence</span><span className="num">{fmt.pct(c.confidence, 2)}</span>
            </div>
            {dissent && <div className="tiny mt-8" style={{ color: 'var(--amber)' }}>Disagrees with ensemble</div>}
          </button>
        )
      })}
    </div>
  )
}

/* ------------------------------------------------------------ alert summary */
export function AlertCreated({ alert }) {
  if (!alert) return <Banner kind="info">No alert recorded (prediction was Normal Traffic, or alert recording disabled).</Banner>
  return (
    <Banner kind={alert.severity === 'critical' || alert.severity === 'high' ? 'warn' : 'info'} title={`Alert #${alert.id} created.`}>
      <span className="row" style={{ display: 'inline-flex', gap: 6 }}>
        <SeverityBadge severity={alert.severity} /> risk {alert.risk_score}
        {alert.mitre?.[0] && <span className="badge">{alert.mitre[0].sub_technique_id || alert.mitre[0].technique_id}</span>}
      </span>{' '}
      <Link to={`/incidents?alert=${alert.id}`}>Open in Incident Management →</Link>
    </Banner>
  )
}

export function useFeatureState(initial = 'DDoS') {
  return useState([...SAMPLES[initial]])
}

/* ------------------------------------------------------------ transparent risk breakdown */
export function RiskFormula({ risk }) {
  if (!risk?.components) return null
  const c = risk.components
  return (
    <span className="num" title="risk = min(100, 100 × severity × confidence + bounded, time-decayed recurrence points)">
      base {c.base?.toFixed?.(1) ?? '—'} (100 × {c.class_severity} × {c.confidence.toFixed(3)}) + recurrence {c.recurrence_points?.toFixed?.(1) ?? '0.0'}
      {(c.prior_same_flow || c.prior_same_source) ? ` (same flow ×${c.prior_same_flow}, same source ×${c.prior_same_source})` : ''}
    </span>
  )
}
