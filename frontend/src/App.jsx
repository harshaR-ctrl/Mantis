import { useEffect, useMemo, useState } from 'react'
import { Background, MarkerType, ReactFlow } from '@xyflow/react'

const API = import.meta.env.DEV ? '/api' : ''
const POLL_MS = 1000
const FEED_KINDS = new Set(['execute', 'verify'])
const TABS = [['overview', 'Overview'], ['proof', 'Live proof'], ['playground', 'Playground'], ['audit', 'Audit chain']]

// Status inks for the light security-paper ground; always paired with a distinct glyph and a text label.
const DECISIONS = {
  ALLOW: { tone: 'good', glyph: 'check', label: 'Accepted', stamp: 'Accepted' },
  CHALLENGE: { tone: 'warning', glyph: 'alert', label: 'On hold', stamp: 'On hold' },
  BLOCK: { tone: 'critical', glyph: 'x', label: 'Rejected', stamp: 'Rejected' },
  REVOKE: { tone: 'critical', glyph: 'x', label: 'Rejected', stamp: 'Rejected' },
}
// Plain-English reason for each code the gateway returns.
const REASONS = {
  INTENT_SIGNATURE_INVALID: 'The payment was changed after the agent signed it.',
  MANDATE_SIGNATURE_INVALID: "The human's mandate signature does not match.",
  DELEGATION_SIGNATURE_INVALID: 'A delegation signature does not match.',
  DELEGATION_SCOPE_WIDENED: 'An agent tried to hand on more authority than it had.',
  CHAIN_LINK_INVALID: 'The chain of delegations is broken.',
  CHAIN_REFERENCE_MISMATCH: 'The request does not match the delegations it names.',
  CHAIN_DOES_NOT_REACH_AGENT: 'The delegation chain does not lead to this agent.',
  DELEGATION_REVOKED: 'An agent in the chain has been revoked.',
  AGENT_REVOKED: 'This agent has been revoked.',
  AGENT_UNKNOWN: 'This agent is not registered.',
  MANDATE_OWNER_INVALID: "The mandate's owner is not a valid human.",
  INTENT_MANDATE_MISMATCH: 'The payment points at a different mandate.',
  NONCE_REPLAYED: 'This exact signed request was already used.',
  TRANSACTION_ID_REUSED: 'This transaction ID was already used.',
  MANDATE_EXPIRED: "The human's mandate has expired.",
  DELEGATION_EXPIRED: 'A delegation has expired.',
  INTENT_EXPIRED: 'The signed request has expired.',
  BENEFICIARY_NOT_PERMITTED: 'This payee is not allowed by the mandate.',
  ACTION_NOT_PERMITTED: 'This agent is not allowed to make purchases.',
  AMOUNT_EXCEEDS_DELEGATED_BUDGET: "The amount is over this agent's budget.",
  AMOUNT_EXCEEDS_MANDATE_BUDGET: "The amount is over the mandate's budget.",
  CUMULATIVE_BUDGET_EXCEEDED: "Total spending would go over the mandate's budget.",
  DELEGATION_CUMULATIVE_BUDGET_EXCEEDED: "Total spending would go over this agent's budget.",
  PURPOSE_DRIFT: 'The purpose does not match what the human approved.',
  BUDGET_SPLITTING_SUSPECTED: 'Looks like a large payment split into small ones.',
  LARGE_SHARE_OF_BUDGET: 'Uses most of the budget in one go.',
  ANOMALOUS_PATTERN: 'Unusual compared with normal payments.',
}
const plain = (code) => REASONS[code] ?? code.toLowerCase().replaceAll('_', ' ')

// The outcome as a person would say it, from the decision and what happened afterwards.
function verdictOf(decision, state, mode) {
  const accepted = (title, sub) => ({ tone: 'good', glyph: 'check', title, sub })
  const rejected = (title, sub) => ({ tone: 'critical', glyph: 'x', title, sub })
  if (decision === 'ALLOW')
    return accepted('Accepted', mode === 'verify' ? 'Dry run: every check passed. Nothing was paid.' : 'Every check passed. The payment was settled (simulated).')
  if (decision === 'CHALLENGE') {
    if (state === 'SETTLED') return accepted('Accepted', 'Approved by the human with an ML-DSA-65 signature, then settled.')
    if (state === 'REJECTED') return rejected('Rejected', 'The human declined it. No money moved.')
    return { tone: 'warning', glyph: 'alert', title: 'On hold', sub: "Every signature is valid, but it needs the human's signed approval before any money moves." }
  }
  if (decision === 'REVOKE') return rejected('Rejected', 'An agent in the chain was revoked. No money moved.')
  return rejected('Rejected', 'No money moved.')
}

function Verdict({ decision, state, mode, reasons = [], amount, beneficiary, compact, children }) {
  const v = verdictOf(decision, state, mode)
  return (
    <div className={`verdict ${v.tone} ${compact ? 'compact' : ''}`} role="status">
      <StatusIcon tone={v.tone} glyph={v.glyph} size={compact ? 28 : 40} />
      <div className="verdict-body">
        <p className="verdict-title">{v.title}</p>
        <p className="verdict-sub">{amount != null && <b>{inr(amount)} → {beneficiary}. </b>}{v.sub}</p>
        {reasons.length > 0 && (
          <ul className="verdict-reasons">{reasons.map((c) => <li key={c}>{plain(c)} <code>{c}</code></li>)}</ul>
        )}
        {children}
      </div>
    </div>
  )
}
const OK = { tone: 'good', glyph: 'check', label: 'Valid' }
const BAD = { tone: 'critical', glyph: 'x', label: 'Invalid' }
const SKIPPED = { tone: 'neutral', glyph: 'dash', label: 'Not reached' }
const INK = { good: '#0f6b2a', critical: '#b3261e', warning: '#8a5300', serious: '#a3461b', neutral: '#7b877f', note: '#1f4d3d' }

async function api(path, opts = {}) {
  const r = await fetch(API + path, { headers: { 'Content-Type': 'application/json' }, ...opts })
  const body = await r.json().catch(() => ({}))
  if (!r.ok) throw Object.assign(new Error(body.error || (typeof body.detail === 'string' ? body.detail : r.statusText)), { code: body.error })
  return body
}

const inr = (paise) =>
  paise == null ? '—' : (paise / 100).toLocaleString('en-IN', { style: 'currency', currency: 'INR', maximumFractionDigits: 0 })
const bytes = (n) => `${n.toLocaleString('en-IN')} B`
const us = (n) => (n >= 1000 ? `${(n / 1000).toFixed(2)} ms` : `${n.toFixed(n < 10 ? 1 : 0)} µs`)
const shortId = (id) => id?.split('.')[0] ?? '—'
const source = (id) => ({ cli: 'Terminal', ui: 'Dashboard' })[id?.split('.')[1]?.split('-')[0]] ?? 'API'
const localTime = (iso) => new Date(iso.endsWith('Z') ? iso : iso + 'Z').toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const serial = (hex) => `№ ${hex.slice(0, 4)} ${hex.slice(4, 8)} ${hex.slice(8, 12)}`.toUpperCase()
const canonical = (obj) => {
  // mirrors the server's canonical_bytes: sorted keys, no whitespace, signature excluded (display only)
  const sort = (v) => Array.isArray(v) ? v.map(sort) : v && typeof v === 'object'
    ? Object.fromEntries(Object.keys(v).sort().filter((k) => k !== 'signature').map((k) => [k, sort(v[k])])) : v
  return JSON.stringify(sort(obj))
}

// ---------------------------------------------------------------- primitives
const GLYPHS = { check: 'M4.6 8.3l2.2 2.2 4.7-4.9', x: 'M5.6 5.6l4.8 4.8M10.4 5.6l-4.8 4.8', alert: 'M8 4.6v4.3M8 11.2v.3', minus: 'M4.8 8h6.4', dash: 'M5.5 8h5' }

function StatusIcon({ tone, glyph, size = 16, title }) {
  return (
    <svg className={`si ${tone}`} width={size} height={size} viewBox="0 0 16 16" role={title ? 'img' : undefined} aria-label={title} aria-hidden={title ? undefined : true}>
      <circle cx="8" cy="8" r="7.5" /><path d={GLYPHS[glyph]} />
    </svg>
  )
}
const Status = ({ s }) => <span className={`status ${s.tone}`}><StatusIcon {...s} />{s.label}</span>

function Stamp({ decision }) {
  const s = DECISIONS[decision]
  if (!s) return null
  return <span className={`stamp ${s.tone}`}><StatusIcon {...s} size={18} />{s.stamp}</span>
}

// Guilloche: rotated hypotrochoids, the security-printing linework, drawn as real SVG geometry.
function Guilloche({ size = 560, className = '' }) {
  const paths = useMemo(() => {
    const out = []
    const c = size / 2
    for (const [R, k, d, copies] of [[size * 0.36, 12, size * 0.11, 30], [size * 0.27, 9, size * 0.09, 26], [size * 0.18, 7, size * 0.05, 18]]) {
      const r = R / k
      for (let j = 0; j < copies; j++) {
        const rot = (j * 2 * Math.PI) / (k * copies)
        let p = ''
        for (let i = 0; i <= 600; i++) {
          const t = (i / 600) * 2 * Math.PI
          const x = (R - r) * Math.cos(t) + d * Math.cos(((R - r) / r) * t)
          const y = (R - r) * Math.sin(t) - d * Math.sin(((R - r) / r) * t)
          const xr = c + x * Math.cos(rot) - y * Math.sin(rot)
          const yr = c + x * Math.sin(rot) + y * Math.cos(rot)
          p += `${i ? 'L' : 'M'}${xr.toFixed(1)} ${yr.toFixed(1)}`
        }
        out.push(p)
      }
    }
    return out
  }, [size])
  return (
    <svg className={`guilloche ${className}`} width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
      {paths.map((d, i) => <path key={i} d={d} />)}
    </svg>
  )
}

// Guilloche border band: phase-shifted sine interlace, tiled along the note's inner frame.
const BAND = (() => {
  const w = 48, h = 14, lines = []
  for (let k = 0; k < 7; k++) {
    let d = ''
    for (let i = 0; i <= 48; i++) {
      const x = i, y = h / 2 + (h / 2 - 1.2) * Math.sin((i / w) * 2 * Math.PI + (k * Math.PI) / 7)
      d += `${i ? 'L' : 'M'}${x} ${y.toFixed(2)}`
    }
    lines.push(`<path d='${d}' fill='none' stroke='%231f4d3d' stroke-width='0.6' opacity='0.55'/>`)
  }
  return `url("data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' width='${w}' height='${h}'>${lines.join('')}</svg>")`
})()
const BAND_V = BAND.replace("width='48' height='14'>", "width='14' height='48'><g transform='rotate(90 7 7)'>").replace('</svg>', '</g></svg>')
const GuillocheFrame = () => (
  <div className="gframe" aria-hidden="true" style={{ '--band': BAND, '--band-v': BAND_V }}>
    <span className="t" /><span className="b" /><span className="l" /><span className="r" />
  </div>
)

const MICRO = 'ML-DSA-65 FIPS 204 · ML-KEM-768 FIPS 203 · SHA3-256 FIPS 202 · AES-256-GCM · '
const Microprint = () => <div className="microprint" aria-hidden="true">{MICRO.repeat(12)}</div>

function CopyButton({ text }) {
  const [done, setDone] = useState(false)
  return (
    <button className="copy" aria-label={`Copy: ${text}`} onClick={async () => {
      await navigator.clipboard?.writeText(text)
      setDone(true)
      setTimeout(() => setDone(false), 1200)
    }}>{done ? 'Copied' : 'Copy'}</button>
  )
}

const Hash = ({ value, n = 16 }) => <code className="hash" title={value}>{value.slice(0, n)}…</code>

function useTransaction(event, seq) {
  const [tx, setTx] = useState(null)
  const tid = event?.transaction_id
  useEffect(() => {
    let cancelled = false
    if (!tid) { setTx(null); return }
    api(`/transactions/${tid}`).then((t) => {
      if (!cancelled) setTx(t.attempts.find((a) => a.attempt_id === event.body.attempt_id) ?? t.attempts.at(-1))
    }).catch(() => !cancelled && setTx(null))
    return () => { cancelled = true }
  }, [event?.seq, tid, seq]) // seq: a later review can settle this transaction
  return tx
}

// ---------------------------------------------------------------- app
export default function App() {
  const [info, setInfo] = useState(null)
  const [bench, setBench] = useState(null)
  const [activity, setActivity] = useState(null)
  const [live, setLive] = useState(null)
  const [follow, setFollow] = useState(true)
  const [pinned, setPinned] = useState(null)
  const [tab, setTab] = useState(() => TABS.some(([k]) => `#${k}` === location.hash) ? location.hash.slice(1) : 'overview')

  useEffect(() => { history.replaceState(null, '', `#${tab}`) }, [tab])
  useEffect(() => {
    api('/crypto/info').then(setInfo).catch(() => {})
    api('/crypto/benchmark').then(setBench).catch(() => {})
  }, [])

  useEffect(() => {
    let since = 0, stopped = false, timer
    async function tick() {
      try {
        const a = await api(`/activity?since=${since}`)
        setLive({ ok: true, at: new Date() })
        if (a.changed) { since = a.seq; setActivity(a) }
      } catch {
        setLive({ ok: false, at: new Date() })
      }
      if (!stopped) timer = setTimeout(tick, POLL_MS)
    }
    tick()
    return () => { stopped = true; clearTimeout(timer) }
  }, [])

  const feed = useMemo(() => (activity?.events ?? []).filter((e) => FEED_KINDS.has(e.kind)), [activity])
  const selected = follow ? feed[0] : pinned
  const open = (e) => { setPinned(e); setFollow(false); setTab('proof') }

  return (
    <div className="app">
      <header className="masthead">
        <div className="brand">
          <span className="wordmark">MANTIS</span>
          <span className="serial-line">№ PQ 0065 · 0768</span>
        </div>
        <nav className="tabs" role="tablist" aria-label="Sections">
          {TABS.map(([k, label]) => (
            <button key={k} role="tab" id={`tab-${k}`} aria-controls={`panel-${k}`} aria-selected={tab === k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>{label}</button>
          ))}
        </nav>
        <div className="masthead-status">
          <LiveIndicator live={live} />
          {info && (info.real_pqc
            ? <span className="pill" title="Crypto library in use"><StatusIcon {...OK} size={14} />{info.backend}</span>
            : <span className="pill alert" role="alert"><StatusIcon {...BAD} size={14} />Mock crypto: not post-quantum</span>)}
          {activity?.chain && <span className="pill"><StatusIcon {...(activity.chain.valid ? OK : BAD)} size={14} />Chain {activity.chain.valid ? 'verified' : `broken at #${activity.chain.broken_at}`}</span>}
        </div>
      </header>
      <Microprint />

      <main id={`panel-${tab}`} role="tabpanel" aria-labelledby={`tab-${tab}`}>
        {tab === 'overview' && <Overview info={info} bench={bench} activity={activity} latest={feed[0]} onOpen={open} />}
        {tab === 'proof' && (
          <div className="proof-layout">
            <section className="note feed" aria-label="Signed requests">
              <div className="note-head">
                <h2>Signed requests</h2>
                <button className={`follow ${follow ? 'on' : ''}`} onClick={() => setFollow(true)} aria-pressed={follow}>
                  <span className="pulse" aria-hidden="true" />{follow ? 'Following' : 'Follow live'}
                </button>
              </div>
              <Feed items={feed} selected={selected} onSelect={(e) => { setPinned(e); setFollow(false) }} />
            </section>
            <section className="note proof" aria-live="polite"><Proof event={selected} seq={activity?.seq} /></section>
          </div>
        )}
        {tab === 'playground' && (
          <div className="play-layout">
            <section className="note"><Playground /></section>
            <aside className="note"><Simulator /></aside>
          </div>
        )}
        {tab === 'audit' && (
          <section className="note">
            <div className="note-head">
              <h2>SHA3-256 audit chain</h2>
              <span className="muted small">Each event stores the previous event's hash, so editing history breaks the chain · {activity?.chain?.count ?? 0} events</span>
            </div>
            <AuditTable events={activity?.events ?? []} />
          </section>
        )}
      </main>
    </div>
  )
}

function LiveIndicator({ live }) {
  if (!live) return <span className="live">Connecting…</span>
  return live.ok
    ? <span className="live on" title={`Last update ${live.at.toLocaleTimeString()}`}><span className="pulse" aria-hidden="true" />Live</span>
    : <span className="live off" role="alert"><StatusIcon {...BAD} size={14} />Gateway offline</span>
}

// ---------------------------------------------------------------- overview
function Overview({ info, bench, activity, latest, onOpen }) {
  return (
    <>
      <div className="overview">
        <section className="note comparison" aria-labelledby="cmp">
          <GuillocheFrame />
          <Guilloche size={620} className="corner" />
          <div className="note-head">
            <h2 id="cmp">Quantum-safe vs classical</h2>
            {bench && <span className="muted small">Measured on this machine · median of {bench.rounds} runs</span>}
          </div>
          <Comparison bench={bench} />
        </section>
        <aside className="latest-col">
          <Latest event={latest} seq={activity?.seq} onOpen={onOpen} stats={activity?.stats} />
        </aside>
      </div>
      <section className="note" aria-labelledby="algos">
        <div className="note-head">
          <h2 id="algos">Primitives in use</h2>
          <span className="muted small">Sizes read from the running library · counts since the gateway started</span>
        </div>
        <Primitives info={info} ops={activity?.stats?.crypto_ops} chain={activity?.chain} />
      </section>
    </>
  )
}

function Comparison({ bench }) {
  if (!bench) return <p className="muted">Measuring…</p>
  const groups = [['signature', 'Signatures', 'Signature'], ['key exchange', 'Key exchange', 'On the wire']]
  return (
    <div className="cmp">
      {groups.map(([kind, title, outLabel]) => {
        const rows = bench.rows.filter((r) => r.kind === kind)
        const [pq, classic] = rows
        const max = Math.max(...rows.map((r) => r.output_bytes))
        const opNames = Object.keys(pq.ops)
        const lastOp = opNames.at(-1)
        return (
          <div key={kind} className="cmp-group">
            <h3>{title} <span className="muted">· {outLabel.toLowerCase()} size</span></h3>
            {rows.map((r) => (
              <div key={r.name} className={`cmp-row ${r.quantum_safe ? 'pq' : 'classic'}`}>
                <div className="cmp-name">
                  <b>{r.name}</b>
                  <span className="cmp-std">{r.quantum_safe ? <Status s={{ ...OK, label: 'Quantum-safe' }} /> : <Status s={{ ...BAD, label: "Broken by Shor's algorithm" }} />}</span>
                </div>
                <div className="engraving" role="img" aria-label={`${r.name}: ${bytes(r.output_bytes)}`}>
                  <span style={{ width: `${Math.max(1.2, (r.output_bytes / max) * 100)}%` }} />
                </div>
                <span className="cmp-val">{bytes(r.output_bytes)}</span>
                <span className="cmp-time">{lastOp} {r.ops[lastOp] != null ? us(r.ops[lastOp]) : us(Object.values(r.ops)[0])}</span>
              </div>
            ))}
            <p className="takeaway">
              {pq.name} is <b>{Math.round(pq.output_bytes / classic.output_bytes)}×</b> larger than {classic.name} and still takes only{' '}
              <b>{us(pq.ops[lastOp])}</b> to {lastOp}.{' '}
              {kind === 'signature'
                ? 'Forging it means solving a lattice problem with no known efficient quantum attack.'
                : 'The extra bytes are what make it survive a quantum computer.'}
            </p>
          </div>
        )
      })}
      <details className="cmp-detail">
        <summary><svg className="chev" width="14" height="14" viewBox="0 0 14 14" aria-hidden="true"><path d="M5 3l4 4-4 4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" /></svg>Full measurements</summary>
        <table>
          <thead><tr><th>Algorithm</th><th>Standard</th><th className="num">Public key</th><th className="num">Output</th><th className="num">Key gen</th><th>Operations</th></tr></thead>
          <tbody>{bench.rows.map((r) => (
            <tr key={r.name}><td><b>{r.name}</b></td><td className="muted">{r.standard}</td><td className="num">{bytes(r.public_key_bytes)}</td>
              <td className="num">{bytes(r.output_bytes)}</td><td className="num">{us(r.keygen_us)}</td>
              <td className="tnum">{Object.entries(r.ops).map(([o, v]) => `${o} ${us(v)}`).join(' · ')}</td></tr>
          ))}</tbody>
        </table>
      </details>
    </div>
  )
}

function Latest({ event, seq, onOpen, stats }) {
  const tx = useTransaction(event, seq)
  if (!event) return <div className="note slip"><h3>Latest request</h3><p className="muted">Waiting for a signed request. Run <code>.\mantis sim</code> and type <code>pay 25000</code>.</p></div>
  const r = tx?.result
  const trace = r?.crypto_trace ?? []
  const ok = trace.filter((t) => t.valid).length
  return (
    <>
      <div className="note slip">
        <div className="slip-head"><h3>Latest request</h3><span className="muted small tnum">{localTime(event.at)} · {source(event.body.agent_id)}</span></div>
        <p className="slip-amount">{inr(event.body.amount)} <span>→ {event.body.beneficiary}</span></p>
        <p className="serialno">{event.transaction_id} · {shortId(event.body.agent_id)}</p>
        <Verdict compact decision={event.body.decision} state={tx?.state} mode={event.kind} reasons={event.body.reason_codes ?? []} />
        <button className="primary open" onClick={() => onOpen(event)}>Open live proof</button>
        {stats && (
          <p className="tally" aria-label="Outcomes this session">
            <span><StatusIcon tone="good" glyph="check" size={14} /><b>{stats.decisions?.ALLOW ?? 0}</b> accepted</span>
            <span><StatusIcon tone="critical" glyph="x" size={14} /><b>{(stats.decisions?.BLOCK ?? 0) + (stats.decisions?.REVOKE ?? 0)}</b> rejected</span>
            <span><StatusIcon tone="warning" glyph="alert" size={14} /><b>{stats.pending_review ?? 0}</b> on hold</span>
          </p>
        )}
      </div>
      <div className="note slip">
        <h3>ML-DSA-65 signatures</h3>
        <p className="slip-figure tnum">{r ? `${ok} / ${trace.length}` : '…'}<span> valid</span></p>
        <ul className="serials">
          {trace.map((t) => (
            <li key={t.object}><StatusIcon {...(t.valid ? OK : BAD)} size={14} title={t.valid ? 'Valid' : 'Invalid'} />
              <span>{t.object.split(' ')[0]}</span><code>{serial(t.message_sha3)}</code></li>
          ))}
        </ul>
      </div>
      <div className="note slip">
        <h3>Transport</h3>
        {r?.channel
          ? <><p className="slip-figure">ML-KEM-768</p><p className="muted small">{bytes(r.channel.kem_ciphertext_bytes)} ciphertext → {r.channel.kdf} → {r.channel.aead} · request sealed {bytes(r.channel.request_ciphertext_bytes)}</p></>
          : <><p className="slip-figure">Direct</p><p className="muted small">Plain JSON; the signatures still prove it end to end.</p></>}
      </div>
    </>
  )
}

function Primitives({ info, ops, chain }) {
  if (!info) return <p className="muted">Loading…</p>
  const { signature: s, kem: k, aead: a, hash: h } = info
  const rows = [
    [s.algorithm, `${s.standard} · level ${s.nist_level}`, s.used_for.join(', '), `${bytes(s.public_key_bytes)} key · ${bytes(s.signature_bytes)} signature`, `${ops?.ml_dsa_verify_ok ?? 0} verified · ${ops?.ml_dsa_verify_fail ?? 0} rejected`],
    [k.algorithm, `${k.standard} · level ${k.nist_level}`, k.used_for.join(', '), `${bytes(k.public_key_bytes)} key · ${bytes(k.ciphertext_bytes)} ciphertext`, `${ops?.ml_kem_decaps ?? 0} sessions`],
    [a.algorithm, `${a.standard} · ${a.kdf}`, a.used_for.join(', '), '256-bit key · ~128-bit post-quantum margin', `${ops?.aes_gcm_open ?? 0} opened · ${ops?.aes_gcm_seal ?? 0} sealed`],
    [h.algorithm, h.standard, h.used_for.join(', '), '32 B digest · ~128-bit post-quantum margin', `${chain?.count ?? 0} linked events`],
  ]
  return (
    <div className="table-wrap flat"><table className="denominations">
      <thead><tr><th>Primitive</th><th>Standard</th><th>Protects</th><th>Size</th><th className="num">Live</th></tr></thead>
      <tbody>{rows.map(([name, std, uses, size, count]) => (
        <tr key={name}><td data-label="Primitive"><b className="denom">{name}</b></td><td data-label="Standard">{std}</td><td data-label="Protects" className="wrap">{uses}</td><td data-label="Size" className="tnum">{size}</td><td data-label="Live" className="num">{count}</td></tr>
      ))}</tbody>
    </table></div>
  )
}

// ---------------------------------------------------------------- live proof
function Feed({ items, selected, onSelect }) {
  if (!items.length) return <p className="muted empty">Waiting for signed requests from the terminal simulator.</p>
  return (
    <ol className="feed-list">
      {items.map((e) => {
        const b = e.body
        const dec = DECISIONS[b.decision]
        const sealed = b.channel && b.channel !== 'direct'
        return (
          <li key={e.seq}>
            <button className={`feed-item v-${dec?.tone ?? 'neutral'} ${selected?.seq === e.seq ? 'selected' : ''}`} onClick={() => onSelect(e)} aria-current={selected?.seq === e.seq}>
              {dec && <StatusIcon {...dec} size={24} />}
              <span className="feed-main">
                <span className={`feed-verdict ${dec?.tone ?? ''}`}>{dec?.label}{e.kind === 'verify' ? ' (dry run)' : ''}</span>
                <span className="feed-title"><b>{shortId(b.agent_id)}</b> → {b.beneficiary} · {inr(b.amount)}</span>
                {b.reason_codes?.length > 0 && <span className="feed-reason">{plain(b.reason_codes[0])}</span>}
                <span className="feed-crypto">
                  {b.signatures_failed
                    ? <span className="tag bad"><StatusIcon {...BAD} size={12} />{b.signatures_failed} signature invalid</span>
                    : <span className="tag"><StatusIcon {...OK} size={12} />{b.signatures_verified ?? 0} ML-DSA-65 valid</span>}
                  {sealed ? <span className="tag"><StatusIcon {...OK} size={12} />ML-KEM sealed</span> : <span className="tag dim">direct</span>}
                </span>
              </span>
              <span className="feed-meta">
                <time>{localTime(e.at)}</time>
                <span className={`src ${source(b.agent_id).toLowerCase()}`}>{source(b.agent_id)}</span>
              </span>
            </button>
          </li>
        )
      })}
    </ol>
  )
}

function Proof({ event, seq }) {
  const tx = useTransaction(event, seq)
  const [view, setView] = useState(null)
  const [reviewMsg, setReviewMsg] = useState(null)
  const tid = event?.transaction_id

  useEffect(() => { setReviewMsg(null) }, [event?.seq])
  useEffect(() => {
    let cancelled = false
    const mid = event?.body.mandate_id
    if (!mid) { setView(null); return }
    api(`/mandates/${mid}/view?agents=${encodeURIComponent(event.body.agent_id ?? '')}`)
      .then((v) => !cancelled && setView(v)).catch(() => !cancelled && setView(null))
    return () => { cancelled = true }
  }, [event?.body.mandate_id, event?.body.agent_id, seq])

  async function review(approve) {
    try {
      const r = await api(`/demo/review/${tid}`, { method: 'POST', body: JSON.stringify({ approve }) })
      setReviewMsg({ text: `${r.review === 'APPROVED' ? 'Approved' : 'Rejected'} with the owner's ML-DSA-65 signature` })
    } catch (e) {
      setReviewMsg(e.code === 'OWNER_KEY_NOT_HELD_BY_DASHBOARD'
        ? { text: "The human's ML-DSA-65 key lives in the terminal simulator's wallet. Sign the review there:", cmd: `review ${tid} --${approve ? 'approve' : 'reject'}` }
        : { text: e.message })
    }
  }

  if (!event) return <div className="empty"><h2>Cryptographic proof</h2><p className="muted">Select a signed request, or send one from the terminal simulator.</p></div>
  if (!tx) return <p className="muted">Loading proof…</p>
  const r = tx.result
  const it = r.intent
  const expected = ['mandate', ...it.delegation_chain.map((d) => `delegation ${d}`), 'intent']
  const traced = Object.fromEntries((r.crypto_trace ?? []).map((t) => [t.object, t]))
  const failed = (r.crypto_trace ?? []).find((t) => !t.valid)

  return (
    <>
      <div className="proof-head">
        <div>
          <h2>Cryptographic proof</h2>
          <p className="serialno">{it.transaction_id} · {source(it.agent_id)} · {localTime(event.at)}</p>
        </div>
        <Stamp decision={r.decision} />
      </div>

      <Verdict decision={r.decision} state={tx.state} mode={r.mode} reasons={r.reason_codes} amount={it.amount} beneficiary={it.beneficiary}>
        {tx.state === 'PENDING_REVIEW' && (
          <div className="actions">
            <button className="primary" onClick={() => review(true)}>Approve (sign)</button>
            <button onClick={() => review(false)}>Reject</button>
          </div>
        )}
      </Verdict>

      <ol className="proof-steps">
        <li>
          <h3><span className="step-n">1</span>Transport: ML-KEM-768 key encapsulation</h3>
          {r.channel ? (
            <div className="kem-flow" aria-label="ML-KEM-768 handshake">
              <div className="node-box"><b>Agent</b><span>encapsulates to the gateway's public key</span></div>
              <div className="arrow"><span>{bytes(r.channel.kem_ciphertext_bytes)} ciphertext</span></div>
              <div className="node-box"><b>Gateway</b><span>decapsulates to a 32-byte shared secret</span></div>
              <div className="arrow"><span>{r.channel.kdf}</span></div>
              <div className="node-box"><b>{r.channel.aead}</b><span>request sealed: {bytes(r.channel.request_ciphertext_bytes)}</span></div>
            </div>
          ) : <p className="muted small">Sent as plain JSON (no session). The signatures below still prove it end to end.</p>}
        </li>
        <li>
          <h3><span className="step-n">2</span>Signatures: ML-DSA-65 over canonical bytes</h3>
          <div className="table-wrap flat">
            <table className="sig">
              <thead><tr><th>Signed object</th><th>Signer</th><th>Context string</th><th className="num">Message</th><th className="num">Signature</th><th>Serial (SHA3 of message)</th><th className="num">Verify</th><th>Result</th></tr></thead>
              <tbody>
                {expected.map((obj) => {
                  const t = traced[obj]
                  return t ? (
                    <tr key={obj} className={t.valid ? '' : 'bad'}>
                      <td><b>{obj}</b></td><td>{shortId(t.signer)}</td><td><code>{t.context}</code></td>
                      <td className="num">{bytes(t.message_bytes)}</td><td className="num">{bytes(t.signature_bytes)}</td>
                      <td><code className="serial">{serial(t.message_sha3)}</code></td><td className="num">{us(t.verify_us)}</td>
                      <td><Status s={t.valid ? OK : BAD} /></td>
                    </tr>
                  ) : (
                    <tr key={obj} className="dim"><td><b>{obj}</b></td><td colSpan={6} className="muted">Not checked: the pipeline stopped at an earlier failure (fail closed)</td><td><Status s={SKIPPED} /></td></tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          {failed && (
            <p className="explain"><StatusIcon {...BAD} size={14} />
              The {failed.object} signature does not match its bytes{failed.object === 'intent' ? ': a signed field was changed after the agent signed it' : ''}. ML-DSA-65 makes forging a matching signature infeasible, even for a quantum computer.</p>
          )}
        </li>
        <li>
          <h3><span className="step-n">3</span>{traced.intent && !traced.intent.valid ? 'The bytes the gateway received (they differ from what the agent signed)' : 'The exact bytes the agent signed'}</h3>
          <pre className="signed-bytes">{canonical(it)}</pre>
          <p className="muted small">SHA3-256 of these bytes: {traced.intent ? <Hash value={traced.intent.message_sha3} n={32} /> : '—'} · signature {it.signature.length.toLocaleString()} base64 characters</p>
        </li>
        <li>
          <h3><span className="step-n">4</span>Recorded in the SHA3-256 audit chain</h3>
          {r.audit ? (
            <div className="chain-link">
              <span><span className="muted small">Previous</span><Hash value={r.audit.prev_hash} n={24} /></span>
              <svg width="28" height="12" viewBox="0 0 28 12" aria-hidden="true"><path d="M1 6h24M20 1l5 5-5 5" fill="none" stroke="currentColor" strokeWidth="1.5" /></svg>
              <span><span className="muted small">This event</span><Hash value={r.audit.hash} n={24} /></span>
            </div>
          ) : <p className="muted small">—</p>}
        </li>
      </ol>

      {reviewMsg && (
        <div className="callout">
          <p>{reviewMsg.text}</p>
          {reviewMsg.cmd && <span className="cmd"><code>mantis&gt; {reviewMsg.cmd}</code><CopyButton text={reviewMsg.cmd} /></span>}
        </div>
      )}

      <div className="graph-head">
        <h3>Delegation chain</h3>
        <span className="muted small">Each arrow is an ML-DSA-65 signature by the parent</span>
      </div>
      <AgentGraph view={view} requester={it.agent_id} chain={it.delegation_chain} trace={traced} />
    </>
  )
}

function AgentGraph({ view, requester, chain, trace }) {
  const { nodes, edges } = useMemo(() => {
    if (!view) return { nodes: [], edges: [] }
    const m = view.mandate
    const depth = { [m.owner_id]: 0, [m.grantee_agent_id]: 1 }
    for (let pass = 0; pass < 8; pass++)
      for (const d of view.delegations) if (depth[d.parent_agent_id] != null && depth[d.child_agent_id] == null) depth[d.child_agent_id] = depth[d.parent_agent_id] + 1
    const byLevel = {}
    view.principals.forEach((p) => (byLevel[depth[p.id] ?? 3] ??= []).push(p))
    const nodes = Object.entries(byLevel).flatMap(([lv, ps]) => ps.map((p, i) => ({
      id: p.id, position: { x: (i - (ps.length - 1) / 2) * 250, y: Number(lv) * 100 },
      data: { label: <div><b>{shortId(p.id)}</b><small>{p.kind} · ML-DSA-65 key{p.status !== 'active' ? ' · revoked' : ''}</small></div> },
      className: `node ${p.kind} ${p.status} ${p.id === requester ? 'requester' : ''}`,
    })))
    const edgeColor = (t) => (t == null ? INK.neutral : t.valid ? INK.good : INK.critical)
    const mt = trace.mandate
    const edges = [{ id: 'mandate', source: m.owner_id, target: m.grantee_agent_id, markerEnd: { type: MarkerType.ArrowClosed, color: edgeColor(mt) },
      label: `mandate${mt ? (mt.valid ? ' · valid' : ' · invalid') : ''}`, style: { stroke: edgeColor(mt), strokeWidth: 2 } }]
    const used = new Set(chain)
    for (const d of view.delegations) {
      const t = trace[`delegation ${d.delegation_id}`]
      const color = d.revoked ? INK.critical : used.has(d.delegation_id) ? edgeColor(t) : '#b9c3bb'
      edges.push({ id: d.delegation_id, source: d.parent_agent_id, target: d.child_agent_id, markerEnd: { type: MarkerType.ArrowClosed, color },
        label: `${d.allowed_actions.join(' + ')} · ${inr(d.max_budget)}${d.revoked ? ' · revoked' : t ? (t.valid ? ' · valid' : ' · invalid') : ''}`,
        style: { stroke: color, strokeWidth: used.has(d.delegation_id) ? 2.5 : 1.5, strokeDasharray: d.revoked ? '5 4' : undefined } })
    }
    return { nodes, edges }
  }, [view, requester, chain, trace])
  if (!view) return <p className="muted small">No mandate.</p>
  return (
    <div className="flow">
      <ReactFlow key={view.mandate.mandate_id} nodes={nodes} edges={edges} fitView fitViewOptions={{ padding: 0.25 }}
        nodesConnectable={false} deleteKeyCode={null} edgesFocusable={false} nodesFocusable={false} elementsSelectable={false} nodesDraggable={false}
        zoomOnScroll={false} preventScrolling={false}>
        <Background gap={18} size={1} color="#cdd8cc" />
      </ReactFlow>
    </div>
  )
}

// ---------------------------------------------------------------- playground
function Playground() {
  const [message, setMessage] = useState('Pay ₹25,000 to Vendor-A for office equipment')
  const [res, setRes] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  async function run(e) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try { setRes(await api('/crypto/playground', { method: 'POST', body: JSON.stringify({ message }) })) } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  const s = res?.signature
  const k = res?.kem
  return (
    <>
      <div className="note-head"><h2>Sign, tamper, encapsulate</h2></div>
      <form className="play-form" onSubmit={run}>
        <label htmlFor="msg" className="muted small">Message to sign with a fresh ML-DSA-65 key</label>
        <div className="play-row">
          <input id="msg" value={message} maxLength={1000} onChange={(e) => setMessage(e.target.value)} />
          <button className="primary" disabled={busy || !message}>{busy ? 'Signing…' : 'Sign and verify'}</button>
        </div>
      </form>
      {error && <p className="explain"><StatusIcon {...BAD} size={14} />{error}</p>}
      {res ? (
        <div className="play-grid">
          <div className="slip inset">
            <h3>ML-DSA-65 signature</h3>
            <dl className="kv">
              <dt>Public key</dt><dd><code>{s.public_key_hex}…</code> <span className="muted">{bytes(s.public_key_bytes)}</span></dd>
              <dt>Signature</dt><dd><code>{s.signature_hex}…</code> <span className="muted">{bytes(s.signature_bytes)}</span></dd>
              <dt>Timing</dt><dd className="tnum">keygen {us(s.keygen_us)} · sign {us(s.sign_us)} · verify {us(s.verify_us)}</dd>
            </dl>
            <div className="verdicts">
              <div><Status s={s.verified ? OK : BAD} /><span className="muted small">Original message</span></div>
              <div><Status s={s.tampered_verified ? OK : { ...BAD, label: 'Rejected' }} /><span className="muted small">One bit flipped: “{s.tampered_message}”</span></div>
            </div>
          </div>
          <div className="slip inset">
            <h3>ML-KEM-768 key encapsulation</h3>
            <dl className="kv">
              <dt>Ciphertext</dt><dd><code>{k.ciphertext_hex}…</code> <span className="muted">{bytes(k.ciphertext_bytes)}</span></dd>
              <dt>Shared secret</dt><dd><Hash value={k.shared_secret_sha3} n={24} /> <span className="muted">SHA3 of {bytes(k.shared_secret_bytes)}</span></dd>
              <dt>Timing</dt><dd className="tnum">keygen {us(k.keygen_us)} · encaps {us(k.encaps_us)} · decaps {us(k.decaps_us)}</dd>
            </dl>
            <div className="verdicts">
              <div><Status s={k.shared_secrets_match ? { ...OK, label: 'Secrets match' } : BAD} /><span className="muted small">Both sides derived the same 32-byte key</span></div>
            </div>
          </div>
        </div>
      ) : <p className="muted empty">Press “Sign and verify” to generate a fresh key, sign the message, and watch a one-bit change get rejected.</p>}
    </>
  )
}

const COMMANDS = [
  ['Start the gateway (terminal 1)', '.\\mantis start'],
  ['Open the simulator (terminal 2)', '.\\mantis sim'],
  ['Create agents with ML-DSA-65 keys', 'setup'],
  ['Signed payment over ML-KEM-768', 'pay 25000'],
  ['Change bytes after signing', 'pay 5000 --tamper-to Vendor-B'],
  ['Resend a signed request', 'replay'],
  ['Run every scenario', 'run all --delay 2'],
]

function Simulator() {
  return (
    <>
      <div className="note-head"><h2>Drive it from a terminal</h2></div>
      <p className="muted small">The simulator holds its own post-quantum keys and talks to the gateway over HTTP. Its requests appear in Live proof within a second.</p>
      <ul className="prompt-list">
        {COMMANDS.map(([label, cmd]) => (
          <li key={cmd}><span className="muted small">{label}</span><span className="cmd"><code>{cmd}</code><CopyButton text={cmd} /></span></li>
        ))}
      </ul>
    </>
  )
}

function AuditTable({ events }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th className="num">#</th><th>Time</th><th>Event</th><th>Subject</th><th>Previous hash</th><th aria-hidden="true" /><th>Hash (SHA3-256)</th></tr></thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.seq}>
              <td className="num">{e.seq}</td><td className="tnum">{localTime(e.at)}</td><td>{e.kind}</td>
              <td><code>{e.transaction_id ?? shortId(e.body.agent_id ?? e.body.principal_id ?? e.body.delegation_id ?? e.body.mandate_id)}</code></td>
              <td><code className="muted">{e.prev_hash.slice(0, 20)}</code></td>
              <td aria-hidden="true"><svg width="20" height="10" viewBox="0 0 20 10"><path d="M1 5h16M13 1l4 4-4 4" fill="none" stroke="currentColor" strokeWidth="1.4" /></svg></td>
              <td><code>{e.hash.slice(0, 20)}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
