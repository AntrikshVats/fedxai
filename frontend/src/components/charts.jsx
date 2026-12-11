/* Lightweight, dependency-free SVG charts with hover tooltips.
   Mark specs: thin bars with 4px rounded data-ends, 2px gaps, 2px lines, recessive grid,
   text in text tokens (never series colour), legends for >= 2 series. */
import { useEffect, useLayoutEffect, useRef, useState } from 'react'

function useWidth() {
  const ref = useRef(null)
  const [w, setW] = useState(600)
  useLayoutEffect(() => {
    if (!ref.current) return
    const ro = new ResizeObserver(([e]) => setW(Math.max(200, e.contentRect.width)))
    ro.observe(ref.current)
    return () => ro.disconnect()
  }, [])
  return [ref, w]
}

function useTip() {
  const [tip, setTip] = useState(null)
  const show = (e, content, host) => {
    const r = host.getBoundingClientRect()
    let x = e.clientX - r.left + 12
    if (x > r.width - 200) x = e.clientX - r.left - 200
    setTip({ x, y: e.clientY - r.top + 12, content })
  }
  return [tip, show, () => setTip(null)]
}

function Tip({ tip }) {
  if (!tip) return null
  return <div className="tooltip" style={{ left: tip.x, top: tip.y }}>{tip.content}</div>
}

export function TipBody({ title, rows }) {
  return (
    <>
      {title && <div className="tt-title">{title}</div>}
      {rows.map(([k, v], i) => <div className="tt-row" key={i}><span>{k}</span><b>{v}</b></div>)}
    </>
  )
}

const niceMax = (v) => {
  if (v <= 0) return 1
  const p = Math.pow(10, Math.floor(Math.log10(v)))
  const n = v / p
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p
}

/* rounded data-end bar path (horizontal, anchored at x0) */
function hbarPath(x0, y, w, h, r = 4) {
  if (w <= 0) return ''
  const rr = Math.min(r, w, h / 2)
  return `M${x0},${y} H${x0 + w - rr} Q${x0 + w},${y} ${x0 + w},${y + rr} V${y + h - rr} Q${x0 + w},${y + h} ${x0 + w - rr},${y + h} H${x0} Z`
}
function vbarPath(x, y0, w, h, r = 4) {
  if (h <= 0) return ''
  const rr = Math.min(r, h, w / 2)
  return `M${x},${y0} V${y0 - h + rr} Q${x},${y0 - h} ${x + rr},${y0 - h} H${x + w - rr} Q${x + w},${y0 - h} ${x + w},${y0 - h + rr} V${y0} Z`
}

/* ------------------------------------------------------------ horizontal bar chart */
export function BarChart({ data, format = (v) => v, max, labelWidth = 150, barH = 14, gap = 10, color = 'var(--cyan)',
  tooltip, valueLabels = true, refLine }) {
  const [ref, w] = useWidth()
  const [tip, show, hide] = useTip()
  const host = useRef(null)
  const mx = max ?? niceMax(Math.max(...data.map(d => d.value), 0))
  const plotW = Math.max(40, w - labelWidth - 70)
  const h = data.length * (barH + gap) + 4
  return (
    <div className="chart" ref={(el) => { ref.current = el; host.current = el }} onMouseLeave={hide}>
      <svg width={w} height={h} role="img">
        {refLine != null && (
          <line x1={labelWidth + (refLine / mx) * plotW} x2={labelWidth + (refLine / mx) * plotW} y1={0} y2={h}
            stroke="var(--text-3)" strokeDasharray="3 3" />
        )}
        {data.map((d, i) => {
          const y = i * (barH + gap) + 2
          const bw = Math.max(0, (d.value / mx) * plotW)
          return (
            <g key={d.label + i}
              onMouseMove={(e) => show(e, tooltip ? tooltip(d) : <TipBody title={d.label} rows={[['Value', format(d.value)]]} />, host.current)}>
              <rect x={0} y={y - gap / 2} width={w} height={barH + gap} fill="transparent" />
              <text className="lbl" x={labelWidth - 8} y={y + barH / 2 + 4} textAnchor="end">{d.label}</text>
              <rect x={labelWidth} y={y} width={plotW} height={barH} fill="var(--surface-2)" rx={3} />
              <path d={hbarPath(labelWidth, y, bw, barH)} fill={d.color || color} />
              {valueLabels && <text className="val" x={labelWidth + plotW + 8} y={y + barH / 2 + 4}>{format(d.value)}</text>}
            </g>
          )
        })}
      </svg>
      <Tip tip={tip} />
    </div>
  )
}

/* ------------------------------------------------------------ vertical column chart (time series counts) */
export function ColumnChart({ data, height = 160, color = 'var(--cyan)', format = (v) => v, tooltip, xLabel = (d) => d.label }) {
  const [ref, w] = useWidth()
  const [tip, show, hide] = useTip()
  const host = useRef(null)
  const pad = { l: 34, r: 8, t: 8, b: 22 }
  const mx = niceMax(Math.max(1, ...data.map(d => d.value)))
  const plotW = w - pad.l - pad.r, plotH = height - pad.t - pad.b
  const n = Math.max(data.length, 1)
  const slot = plotW / n
  const bw = Math.max(2, Math.min(18, slot - 2))
  const ticks = [0, mx / 2, mx]
  const every = Math.ceil(n / 8)
  return (
    <div className="chart" ref={(el) => { ref.current = el; host.current = el }} onMouseLeave={hide}>
      <svg width={w} height={height}>
        <g className="grid">{ticks.map(t => <line key={t} x1={pad.l} x2={w - pad.r} y1={pad.t + plotH - (t / mx) * plotH} y2={pad.t + plotH - (t / mx) * plotH} />)}</g>
        <g className="axis">{ticks.map(t => <text key={t} x={pad.l - 6} y={pad.t + plotH - (t / mx) * plotH + 4} textAnchor="end">{format(t)}</text>)}</g>
        {data.map((d, i) => {
          const x = pad.l + i * slot + (slot - bw) / 2
          const bh = (d.value / mx) * plotH
          return (
            <g key={i} onMouseMove={(e) => show(e, tooltip ? tooltip(d) : <TipBody title={xLabel(d)} rows={[['Count', format(d.value)]]} />, host.current)}>
              <rect x={pad.l + i * slot} y={pad.t} width={slot} height={plotH} fill="transparent" />
              <path d={vbarPath(x, pad.t + plotH, bw, bh)} fill={d.color || color} />
              {i % every === 0 && <text className="lbl" x={x + bw / 2} y={height - 6} textAnchor="middle">{xLabel(d)}</text>}
            </g>
          )
        })}
      </svg>
      <Tip tip={tip} />
    </div>
  )
}

/* ------------------------------------------------------------ horizontal stacked bars */
export function StackedBars({ rows, keys, colors, labelWidth = 120, barH = 16, gap = 12, format = (v) => v, normalize = false }) {
  const [ref, w] = useWidth()
  const [tip, show, hide] = useTip()
  const host = useRef(null)
  const totals = rows.map(r => keys.reduce((s, k) => s + (r.values[k] || 0), 0))
  const mx = normalize ? 1 : niceMax(Math.max(1, ...totals))
  const plotW = Math.max(40, w - labelWidth - 60)
  const h = rows.length * (barH + gap)
  return (
    <div className="chart" ref={(el) => { ref.current = el; host.current = el }} onMouseLeave={hide}>
      <div className="legend" style={{ marginBottom: 8 }}>{keys.map(k => <span key={k}><i style={{ background: colors[k] }} />{k}</span>)}</div>
      <svg width={w} height={h}>
        {rows.map((r, i) => {
          const y = i * (barH + gap)
          let x = labelWidth
          const tot = totals[i] || 1
          const segs = keys.filter(k => (r.values[k] || 0) > 0)
          return (
            <g key={r.label}>
              <text className="lbl" x={labelWidth - 8} y={y + barH / 2 + 4} textAnchor="end">{r.label}</text>
              <rect x={labelWidth} y={y} width={plotW} height={barH} fill="var(--surface-2)" rx={3} />
              {segs.map((k, j) => {
                const v = r.values[k]
                const sw = ((normalize ? v / tot : v) / mx) * plotW
                const last = j === segs.length - 1
                const el = (
                  <path key={k} d={last ? hbarPath(x, y, Math.max(0, sw - 0), barH) : `M${x},${y}h${Math.max(0, sw - 2)}v${barH}h${-Math.max(0, sw - 2)}z`}
                    fill={colors[k]}
                    onMouseMove={(e) => show(e, <TipBody title={`${r.label} · ${k}`} rows={[['Value', format(v)], ['Share', `${((v / tot) * 100).toFixed(1)}%`]]} />, host.current)} />
                )
                x += sw
                return el
              })}
              <text className="val" x={labelWidth + plotW + 8} y={y + barH / 2 + 4}>{format(totals[i])}</text>
            </g>
          )
        })}
      </svg>
      <Tip tip={tip} />
    </div>
  )
}

/* ------------------------------------------------------------ multi-series line chart over categories */
export function LineChart({ categories, series, height = 240, yDomain, format = (v) => v, yLabel, bands = false }) {
  const [ref, w] = useWidth()
  const [hover, setHover] = useState(null)
  const host = useRef(null)
  const pad = { l: 44, r: 110, t: 12, b: 28 }
  const plotW = w - pad.l - pad.r, plotH = height - pad.t - pad.b
  const all = series.flatMap(s => s.points.flatMap(p => [p.y - (p.err || 0), p.y + (p.err || 0)])).filter(v => v != null)
  const [y0, y1] = yDomain || [Math.max(0, Math.floor(Math.min(...all) * 10) / 10), Math.ceil(Math.max(...all) * 10) / 10]
  const sy = (v) => pad.t + plotH - ((v - y0) / ((y1 - y0) || 1)) * plotH
  const sx = (i) => pad.l + (categories.length === 1 ? plotW / 2 : (i / (categories.length - 1)) * plotW)
  const ticks = [0, 0.25, 0.5, 0.75, 1].map(t => y0 + t * (y1 - y0))
  const onMove = (e) => {
    const r = host.current.getBoundingClientRect()
    const x = e.clientX - r.left
    let best = 0
    categories.forEach((_, i) => { if (Math.abs(sx(i) - x) < Math.abs(sx(best) - x)) best = i })
    setHover({ i: best, x: sx(best) > w - 220 ? sx(best) - 210 : sx(best) + 12, y: e.clientY - r.top + 10 })
  }
  // end labels, nudged apart
  const ends = series.map(s => ({ name: s.name, color: s.color, y: sy(s.points[s.points.length - 1].y) })).sort((a, b) => a.y - b.y)
  for (let i = 1; i < ends.length; i++) if (ends[i].y - ends[i - 1].y < 13) ends[i].y = ends[i - 1].y + 13
  return (
    <div className="chart" ref={(el) => { ref.current = el; host.current = el }} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
      {series.length > 1 && <div className="legend" style={{ marginBottom: 6 }}>{series.map(s => <span key={s.name}><i style={{ background: s.color }} />{s.name}</span>)}</div>}
      <svg width={w} height={height}>
        <g className="grid">{ticks.map((t, i) => <line key={i} x1={pad.l} x2={pad.l + plotW} y1={sy(t)} y2={sy(t)} />)}</g>
        <g className="axis">
          {ticks.map((t, i) => <text key={i} x={pad.l - 6} y={sy(t) + 4} textAnchor="end">{format(t)}</text>)}
          {categories.map((c, i) => <text key={c} x={sx(i)} y={height - 8} textAnchor="middle">{c}</text>)}
          {yLabel && <text x={pad.l} y={8} textAnchor="start">{yLabel}</text>}
        </g>
        {bands && series.map(s => (
          <path key={s.name + 'b'} fill={s.color} opacity={0.12} d={
            s.points.map((p, i) => `${i ? 'L' : 'M'}${sx(i)},${sy(p.y + (p.err || 0))}`).join('') +
            [...s.points].reverse().map((p, j) => `L${sx(s.points.length - 1 - j)},${sy(p.y - (p.err || 0))}`).join('') + 'Z'} />
        ))}
        {series.map(s => (
          <g key={s.name}>
            <path fill="none" stroke={s.color} strokeWidth={2} d={s.points.map((p, i) => `${i ? 'L' : 'M'}${sx(i)},${sy(p.y)}`).join('')} />
            {s.points.map((p, i) => <circle key={i} cx={sx(i)} cy={sy(p.y)} r={4} fill={s.color} stroke="var(--surface-1)" strokeWidth={2} />)}
          </g>
        ))}
        {ends.map(e => <text key={e.name} className="lbl" x={pad.l + plotW + 10} y={e.y + 4}>{e.name}</text>)}
        {hover && <line x1={sx(hover.i)} x2={sx(hover.i)} y1={pad.t} y2={pad.t + plotH} stroke="var(--text-3)" strokeDasharray="3 3" />}
      </svg>
      {hover && (
        <div className="tooltip" style={{ left: hover.x, top: hover.y }}>
          <TipBody title={categories[hover.i]} rows={series.map(s => [s.name, `${format(s.points[hover.i].y)}${s.points[hover.i].err ? ` ± ${format(s.points[hover.i].err)}` : ''}`])} />
        </div>
      )}
    </div>
  )
}

/* ------------------------------------------------------------ heatmap (sequential, single hue) */
function seq(t) {
  // single-hue cyan ramp on the dark surface: low values recede toward the surface
  const a = [24, 40, 64], b = [34, 211, 238]
  const c = a.map((v, i) => Math.round(v + (b[i] - v) * Math.max(0, Math.min(1, t))))
  return `rgb(${c.join(',')})`
}
export function Heatmap({ rows, cols, values, domain = [0, 1], format = (v) => v, cell = 34, labelWidth = 90, showValues = true, title = (r, c) => `${r} × ${c}` }) {
  const [tip, show, hide] = useTip()
  const host = useRef(null)
  const w = labelWidth + cols.length * cell
  const h = 28 + rows.length * cell
  const [d0, d1] = domain
  return (
    <div className="chart" ref={host} onMouseLeave={hide} style={{ overflowX: 'auto' }}>
      <svg width={w} height={h}>
        {cols.map((c, j) => <text key={c} className="lbl" x={labelWidth + j * cell + cell / 2} y={16} textAnchor="middle">{c}</text>)}
        {rows.map((r, i) => (
          <g key={r}>
            <text className="lbl" x={labelWidth - 8} y={28 + i * cell + cell / 2 + 4} textAnchor="end">{r}</text>
            {cols.map((c, j) => {
              const v = values[i][j]
              const t = v == null ? 0 : (v - d0) / ((d1 - d0) || 1)
              return (
                <g key={c} onMouseMove={(e) => show(e, <TipBody title={title(r, c)} rows={[['Value', v == null ? '—' : format(v)]]} />, host.current)}>
                  <rect x={labelWidth + j * cell + 1} y={28 + i * cell + 1} width={cell - 2} height={cell - 2} rx={3} fill={v == null ? 'var(--surface-2)' : seq(t)} />
                  {showValues && v != null && (
                    <text x={labelWidth + j * cell + cell / 2} y={28 + i * cell + cell / 2 + 4} textAnchor="middle"
                      style={{ fontSize: 10.5, fill: t > 0.6 ? '#04212A' : 'var(--text)', fontVariantNumeric: 'tabular-nums' }}>{format(v)}</text>
                  )}
                </g>
              )
            })}
          </g>
        ))}
      </svg>
      <div className="row tiny faint" style={{ gap: 6, marginTop: 6 }}>
        <span>{format(d0)}</span>
        <span style={{ width: 120, height: 8, borderRadius: 2, background: `linear-gradient(90deg, ${seq(0)}, ${seq(1)})` }} />
        <span>{format(d1)}</span>
      </div>
      <Tip tip={tip} />
    </div>
  )
}

/* ------------------------------------------------------------ SHAP waterfall (diverging blue <-> red) */
const POS = '#eb6263', NEG = '#338ced'
export function Waterfall({ base, output, contributions, maxRows = 10, labelWidth = 170, unit = 'probability' }) {
  const [ref, w] = useWidth()
  const [tip, show, hide] = useTip()
  const host = useRef(null)
  const top = contributions.slice(0, maxRows)
  const restSum = contributions.slice(maxRows).reduce((s, c) => s + c.shap_value, 0)
  const items = [...top]
  if (contributions.length > maxRows) items.push({ feature: `${contributions.length - maxRows} other features`, shap_value: restSum, value: null })
  // cumulative path from base
  let cur = base
  const steps = items.map(c => { const s = { ...c, start: cur, end: cur + c.shap_value }; cur += c.shap_value; return s })
  const lo = Math.min(base, output, ...steps.map(s => Math.min(s.start, s.end)))
  const hi = Math.max(base, output, ...steps.map(s => Math.max(s.start, s.end)))
  const span = (hi - lo) || 1
  const plotW = Math.max(60, w - labelWidth - 90)
  const sx = (v) => labelWidth + ((v - lo) / span) * plotW
  const rowH = 22
  const h = (steps.length + 2) * rowH + 10
  return (
    <div className="chart" ref={(el) => { ref.current = el; host.current = el }} onMouseLeave={hide}>
      <div className="legend" style={{ marginBottom: 6 }}>
        <span><i style={{ background: POS }} />raises {unit}</span><span><i style={{ background: NEG }} />lowers {unit}</span>
      </div>
      <svg width={w} height={h}>
        <line x1={sx(base)} x2={sx(base)} y1={0} y2={h - rowH} stroke="var(--text-3)" strokeDasharray="3 3" />
        <text className="lbl" x={labelWidth - 8} y={14} textAnchor="end">Base value (background mean)</text>
        <text className="val" x={sx(base) + 6} y={14}>{base.toFixed(3)}</text>
        {steps.map((s, i) => {
          const y = (i + 1) * rowH
          const x0 = sx(Math.min(s.start, s.end)), x1 = sx(Math.max(s.start, s.end))
          const pos = s.shap_value >= 0
          return (
            <g key={s.feature} onMouseMove={(e) => show(e, <TipBody title={s.feature} rows={[
              ['Feature value', s.value == null ? '—' : Number(s.value).toPrecision(5)], ['SHAP contribution', `${s.shap_value >= 0 ? '+' : ''}${s.shap_value.toFixed(4)}`],
              ['Running total', s.end.toFixed(4)]]} />, host.current)}>
              <rect x={0} y={y} width={w} height={rowH} fill="transparent" />
              <text className="lbl" x={labelWidth - 8} y={y + 15} textAnchor="end">{s.feature}</text>
              <rect x={x0} y={y + 4} width={Math.max(1.5, x1 - x0)} height={rowH - 8} rx={3} fill={pos ? POS : NEG} />
              <text className="val" x={labelWidth + plotW + 14} y={y + 15} style={{ fill: pos ? POS : NEG }}>{pos ? '+' : ''}{s.shap_value.toFixed(3)}</text>
            </g>
          )
        })}
        <g>
          <text className="lbl" x={labelWidth - 8} y={(steps.length + 1) * rowH + 15} textAnchor="end" style={{ fill: 'var(--text)', fontWeight: 600 }}>Model output</text>
          <line x1={sx(output)} x2={sx(output)} y1={rowH} y2={(steps.length + 2) * rowH} stroke="var(--cyan)" strokeWidth={2} />
          <text className="val" x={labelWidth + plotW + 14} y={(steps.length + 1) * rowH + 15} style={{ fontWeight: 600 }}>{output.toFixed(4)}</text>
        </g>
      </svg>
      <Tip tip={tip} />
    </div>
  )
}

/* tiny inline sparkline-free meter */
export function Meter({ value, color = 'var(--cyan)', width = 80 }) {
  return (
    <span style={{ display: 'inline-block', width, height: 6, background: 'var(--surface-3)', borderRadius: 3, overflow: 'hidden', verticalAlign: 'middle' }}>
      <span style={{ display: 'block', width: `${Math.max(0, Math.min(1, value)) * 100}%`, height: '100%', background: color, borderRadius: 3 }} />
    </span>
  )
}

export function usePrevious(v) { const r = useRef(); useEffect(() => { r.current = v }); return r.current }
