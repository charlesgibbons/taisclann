import { Fragment, useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { get, type Doc, type FactSheetType, type Field } from '../api'
import { useApp } from '../context'

// inkOn picks dark or white text for a coloured background, whichever reads
// better (WCAG contrast), since fact sheet type colours are chosen by people.
export function inkOn(bg: string): string {
  const m = /^#?([0-9a-f]{6})$/i.exec(bg.trim())
  if (!m) return '#fff'
  const lum = [0, 2, 4].map((i) => parseInt(m[1].slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
  const l = 0.2126 * lum[0] + 0.7152 * lum[1] + 0.0722 * lum[2]
  const white = 1.05 / (l + 0.05)
  const dark = (l + 0.05) / (0.0168 + 0.05) // #1d2433
  return white >= dark ? '#fff' : '#1d2433'
}

export function TypeBadge({ type, small }: { type: string; small?: boolean }) {
  const { typeOf } = useApp()
  const t = typeOf(type)
  return (
    <span className={'type-badge' + (small ? ' small' : '')} style={{ background: t?.colour ?? '#6c757d', color: inkOn(t?.colour ?? '#6c757d') }}>
      {t?.label ?? type}
    </span>
  )
}

export function Completeness({ value, size = 'bar' }: { value: number; size?: 'bar' | 'ring' }) {
  const pct = Math.round(value * 100)
  const colour = pct >= 80 ? 'var(--good)' : pct >= 50 ? 'var(--warn)' : 'var(--bad)'
  if (size === 'ring') {
    const r = 22
    const c = 2 * Math.PI * r
    return (
      <div className="ring" title={`${pct}% of recommended fields completed`}>
        <svg width="56" height="56" viewBox="0 0 56 56">
          <circle cx="28" cy="28" r={r} stroke="var(--line)" strokeWidth="6" fill="none" />
          <circle cx="28" cy="28" r={r} stroke={colour} strokeWidth="6" fill="none" strokeDasharray={`${(c * pct) / 100} ${c}`}
            strokeLinecap="round" transform="rotate(-90 28 28)" />
        </svg>
        <span>{pct}%</span>
      </div>
    )
  }
  return (
    <div className="cbar" title={`${pct}% complete`}>
      <div style={{ width: `${pct}%`, background: colour }} />
      <span>{pct}%</span>
    </div>
  )
}

export function Modal({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [onClose])
  return (
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={'modal' + (wide ? ' wide' : '')} role="dialog" aria-label={title}>
        <div className="modal-head">
          <h2>{title}</h2>
          <button className="icon-btn" onClick={onClose} aria-label="Close">×</button>
        </div>
        {children}
      </div>
    </div>
  )
}

export function ErrorNote({ error }: { error: string | null }) {
  if (!error) return null
  return <div className="note error" role="alert">{error}</div>
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children}
    </div>
  )
}

export function Severity({ s }: { s: string }) {
  return <span className={'sev sev-' + s}>{s}</span>
}

export function FactSheetLink({ type, id, name }: { type: string; id: string; name: string }) {
  return (
    <Link to={`/fs/${type}/${id}`} className="fs-link">
      <TypeBadge type={type} small /> {name}
    </Link>
  )
}

function ReferenceInput({ field, value, onChange }: { field: Field; value: string; onChange: (v: string) => void }) {
  const [opts, setOpts] = useState<Doc[]>([])
  useEffect(() => {
    if (field.refType) get<{ items: Doc[] }>(`/api/fs/${field.refType}?limit=500&sort=name`).then((r) => setOpts(r.items)).catch(() => {})
  }, [field.refType])
  return (
    <select value={value ?? ''} onChange={(e) => onChange(e.target.value)}>
      <option value="">—</option>
      {opts.map((o) => (
        <option key={o.id} value={o.data.name}>{o.data.name}</option>
      ))}
    </select>
  )
}

export function FieldInput({ field, value, onChange }: { field: Field; value: any; onChange: (v: any) => void }) {
  switch (field.type) {
    case 'textarea':
      return <textarea rows={3} value={value ?? ''} onChange={(e) => onChange(e.target.value)} />
    case 'select':
      return (
        <select value={value ?? ''} onChange={(e) => onChange(e.target.value)}>
          <option value="">—</option>
          {(field.options ?? []).map((o) => <option key={o}>{o}</option>)}
          {value && !(field.options ?? []).includes(value) && <option>{value}</option>}
        </select>
      )
    case 'number':
      return <input type="number" value={value ?? ''} onChange={(e) => onChange(e.target.value === '' ? '' : Number(e.target.value))} />
    case 'date':
      return <input type="date" value={value ?? ''} onChange={(e) => onChange(e.target.value)} />
    case 'tags':
      return (
        <input
          value={Array.isArray(value) ? value.join(', ') : value ?? ''}
          placeholder="comma separated"
          onChange={(e) => onChange(e.target.value.split(',').map((s) => s.trim()).filter(Boolean))}
        />
      )
    case 'reference':
      return <ReferenceInput field={field} value={value} onChange={onChange} />
    case 'url':
      return <input type="url" value={value ?? ''} onChange={(e) => onChange(e.target.value)} />
    default:
      return <input value={value ?? ''} onChange={(e) => onChange(e.target.value)} />
  }
}

// Removes empty values so documents stay tidy (no schema to satisfy).
export function compact(data: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = {}
  for (const [k, v] of Object.entries(data)) {
    if (v === '' || v === null || v === undefined) continue
    if (Array.isArray(v) && v.length === 0) continue
    out[k] = v
  }
  return out
}

export function FieldGrid({ type, data, onChange }: { type: FactSheetType; data: Record<string, any>; onChange: (d: Record<string, any>) => void }) {
  return (
    <div className="field-grid">
      {type.fields.map((f, i) => (
        <Fragment key={f.key}>
        {f.group && f.group !== type.fields[i - 1]?.group && <h3 className="field-group">{f.group}</h3>}
        <label className={f.type === 'textarea' ? 'span2' : ''}>
          <span className="lbl">
            {f.label}
            {f.recommended && <i className="rec" title="Recommended: counts towards completeness">●</i>}
            {f.sensitive && <i className="sens" title="Sensitive: encrypted, and shown only to people allowed to see it"> (sensitive)</i>}
          </span>
          {data[f.key] === '[restricted]'
            ? <input value="Restricted: you cannot see or change this" disabled />
            : <FieldInput field={f} value={data[f.key]} onChange={(v) => onChange({ ...data, [f.key]: v })} />}
          {f.help && <small>{f.help}</small>}
        </label>
        </Fragment>
      ))}
    </div>
  )
}
