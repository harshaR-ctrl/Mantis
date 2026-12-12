import { useEffect, useMemo, useState } from 'react'
import { Background, MarkerType, ReactFlow } from '@xyflow/react'
import { sha3_256 } from '@noble/hashes/sha3.js'
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'

const API = import.meta.env.DEV ? '/api' : ''
const POLL_MS = 1000
const FEED_KINDS = new Set(['execute', 'verify'])
const TABS = [['overview', 'Home'], ['proof', 'Payments'], ['playground', 'Try it'], ['audit', 'History']]

// Status inks for the light security-paper ground; always paired with a distinct glyph and a text label.
const DECISIONS = {
  ALLOW: { tone: 'good', glyph: 'check', label: 'Accepted', stamp: 'Accepted' },
  CHALLENGE: { tone: 'warning', glyph: 'alert', label: 'On hold', stamp: 'On hold' },
  BLOCK: { tone: 'critical', glyph: 'x', label: 'Rejected', stamp: 'Rejected' },
  REVOKE: { tone: 'critical', glyph: 'x', label: 'Rejected', stamp: 'Rejected' },
}
// Plain-English reason for each code the gateway returns.
const REASONS = {
  INTENT_SIGNATURE_INVALID: 'Someone changed the payment after the assistant signed it.',
  MANDATE_SIGNATURE_INVALID: "The owner's signature on the permission is fake or broken.",
  DELEGATION_SIGNATURE_INVALID: 'A hand-over signature is fake or broken.',
  DELEGATION_SCOPE_WIDENED: 'An assistant tried to give away more power than it had.',
  CHAIN_LINK_INVALID: 'The chain of permissions is broken.',
  CHAIN_REFERENCE_MISMATCH: 'The request does not match the permissions it claims.',
  CHAIN_DOES_NOT_REACH_AGENT: 'The permission chain does not reach this assistant.',
  DELEGATION_REVOKED: 'An assistant in the chain was blocked by the owner.',
  AGENT_REVOKED: 'This assistant was blocked by the owner.',
  AGENT_UNKNOWN: 'This assistant is unknown.',
  MANDATE_OWNER_INVALID: 'The owner of this permission is not a real person.',
  INTENT_MANDATE_MISMATCH: 'The payment points at a different permission.',
  NONCE_REPLAYED: 'This exact request was already used once (copy attack).',
  TRANSACTION_ID_REUSED: 'This transaction ID was already used.',
  MANDATE_EXPIRED: "The owner's permission has expired.",
  DELEGATION_EXPIRED: 'A hand-over permission has expired.',
  INTENT_EXPIRED: 'The signed request has expired.',
  BENEFICIARY_NOT_PERMITTED: 'The owner did not allow paying this person or shop.',
  ACTION_NOT_PERMITTED: 'This assistant is only allowed to compare prices, not buy.',
  AMOUNT_EXCEEDS_DELEGATED_BUDGET: "The amount is more than this assistant may spend.",
  AMOUNT_EXCEEDS_MANDATE_BUDGET: "The amount is more than the owner allowed.",
  CUMULATIVE_BUDGET_EXCEEDED: "Total spending would go over the owner's limit.",
  DELEGATION_CUMULATIVE_BUDGET_EXCEEDED: "Total spending would go over this assistant's limit.",
  PURPOSE_DRIFT: 'The reason for paying does not match what the owner approved.',
  BUDGET_SPLITTING_SUSPECTED: 'Many small payments in a row — may be a big payment cut into pieces.',
  LARGE_SHARE_OF_BUDGET: 'Uses most of the budget in one go.',
  UNUSUAL_AMOUNT_FOR_TIME: 'This amount is unusual for this time of day, compared with 284,807 real card payments.',
  ANOMALOUS_PATTERN: 'Unusual compared with normal payments.',
  AUTHORITY_CITATION_MISMATCH: "The payment points at the wrong part of the owner's permission.",
  INTENT_EXPIRY_TOO_FAR: 'The signed request stays valid for too long (at most 1 hour), so it could be saved and used later.',
  MANDATE_NOT_REGISTERED: "The owner's permission was never registered with MANTIS.",
  DELEGATION_NOT_REGISTERED: 'A hand-over was never registered with MANTIS, or differs from the registered one.',
  REVOCATION_SIGNATURE_INVALID: "The block request was not signed by who it claims.",
  REVOCATION_NOT_AUTHORIZED: 'Only the owner, or the assistant that handed on the power, can block this assistant.',
}
const who = (obj) => obj === 'mandate' ? "Owner's permission" : obj === 'intent' ? 'Payment request' : 'Hand-over to next assistant'
const plain = (code) => REASONS[code] ?? code.toLowerCase().replaceAll('_', ' ')

// The outcome as a person would say it, from the decision and what happened afterwards.
function verdictOf(decision, state, mode) {
  const accepted = (title, sub) => ({ tone: 'good', glyph: 'check', title, sub })
  const rejected = (title, sub) => ({ tone: 'critical', glyph: 'x', title, sub })
  if (decision === 'ALLOW')
    return accepted('Accepted', mode === 'verify' ? 'Practice check only: everything was correct. No money was sent.' : 'Everything was correct, so the payment was made (practice money).')
  if (decision === 'CHALLENGE') {
    if (state === 'SETTLED') return accepted('Accepted', 'The owner said yes, so the payment was made.')
    if (state === 'REJECTED') return rejected('Rejected', 'The owner said no. No money was sent.')
    return { tone: 'warning', glyph: 'alert', title: 'On hold', sub: 'Everything is signed correctly, but something looks unusual. The owner must say yes before any money is sent.' }
  }
  if (decision === 'REVOKE') return rejected('Rejected', 'One of the assistants was blocked by the owner. No money was sent.')
  return rejected('Rejected', 'No money was sent.')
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
          <ul className="verdict-reasons">{reasons.map((c) => <li key={c} title={c}>{plain(c)}</li>)}</ul>
        )}
        {children}
      </div>
    </div>
  )
}
const OK = { tone: 'good', glyph: 'check', label: 'Correct' }
const BAD = { tone: 'critical', glyph: 'x', label: 'Wrong' }
const SKIPPED = { tone: 'neutral', glyph: 'dash', label: 'Not checked' }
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
const source = (id) => ({ cli: 'Terminal', ui: 'Dashboard', sim: 'Simulator' })[id?.split('.')[1]?.split('-')[0]] ?? 'API'
const localTime = (iso) => new Date(iso.endsWith('Z') ? iso : iso + 'Z').toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })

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
  const [model, setModel] = useState(null)
  const [activity, setActivity] = useState(null)
  const [live, setLive] = useState(null)
  const [follow, setFollow] = useState(true)
  const [pinned, setPinned] = useState(null)
  const [tab, setTab] = useState(() => TABS.some(([k]) => `#${k}` === location.hash) ? location.hash.slice(1) : 'overview')

  useEffect(() => { history.replaceState(null, '', `#${tab}`) }, [tab])
  useEffect(() => {
    api('/crypto/info').then(setInfo).catch(() => {})
    api('/crypto/benchmark').then(setBench).catch(() => {})
    api('/risk/model').then(setModel).catch(() => {})
  }, [])

  useEffect(() => {
    // Pushed over server-sent events (~0.15 s); falls back to polling if the stream isn't available.
    let since = 0, stopped = false, timer, es
    const apply = (a) => {
      setLive({ ok: true, at: new Date() })
      if (!a.changed) return
      since = a.seq
      // each update carries only new records: merge them in, newest first, keeping the latest 400
      setActivity((prev) => ({ ...a, events: [...a.events, ...(prev?.events ?? []).filter((e) => e.seq < (a.events.at(-1)?.seq ?? Infinity))].slice(0, 400) }))
    }
    async function tick() {
      try { apply(await api(`/activity?since=${since}`)) } catch { setLive({ ok: false, at: new Date() }) }
      if (!stopped) timer = setTimeout(tick, POLL_MS)
    }
    if (window.EventSource) {
      es = new EventSource(`${API}/events`)
      es.onmessage = (e) => apply(JSON.parse(e.data))
      es.onerror = () => setLive({ ok: false, at: new Date() })  // EventSource reconnects by itself
    } else tick()
    return () => { stopped = true; clearTimeout(timer); es?.close() }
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
            : <span className="pill alert" role="alert"><StatusIcon {...BAD} size={14} />Test mode: not quantum-safe</span>)}
          {activity?.chain && <span className="pill"><StatusIcon {...(activity.chain.valid ? OK : BAD)} size={14} />History {activity.chain.valid ? 'untouched' : `changed at #${activity.chain.broken_at}`}</span>}
        </div>
      </header>
      <Microprint />

      <main id={`panel-${tab}`} role="tabpanel" aria-labelledby={`tab-${tab}`}>
        {tab === 'overview' && <Overview info={info} bench={bench} model={model} activity={activity} latest={feed[0]} onOpen={open} />}
        {tab === 'proof' && (
          <div className="proof-layout">
            <section className="note feed" aria-label="Signed requests">
              <div className="note-head">
                <h2>All payments</h2>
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
            <div className="play-main">
              <section className="note"><TrickAssistant onOpenProof={() => { setFollow(true); setTab('proof') }} /></section>
              <section className="note"><PaymentTester onOpenProof={() => { setFollow(true); setTab('proof') }} /></section>
              <section className="note"><Playground /></section>
            </div>
            <aside className="play-side">
              <section className="note"><Scenarios onOpenProof={() => { setFollow(true); setTab('proof') }} /></section>
              <section className="note"><Simulator /></section>
            </aside>
          </div>
        )}
        {tab === 'audit' && (
          <section className="note">
            <div className="note-head">
              <h2>Tamper-proof history</h2>
              <span className="muted small">Every record holds the fingerprint of the one before it, so changing the past is caught · {activity?.chain?.count ?? 0} records</span>
            </div>
            <TreeHeadCard seq={activity?.seq} />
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
function Overview({ info, bench, model, activity, latest, onOpen }) {
  return (
    <>
      <KeyNumbers stats={activity?.stats} chain={activity?.chain} />
      <BenchCard />
      <div className="overview">
        <section className="note comparison" aria-labelledby="cmp">
          <GuillocheFrame />
          <Guilloche size={620} className="corner" />
          <div className="note-head">
            <h2 id="cmp">New lock vs old lock</h2>
            {bench && <span className="muted small">Measured live on this computer</span>}
          </div>
          <Comparison bench={bench} />
        </section>
        <aside className="latest-col">
          <Latest event={latest} seq={activity?.seq} onOpen={onOpen} stats={activity?.stats} />
        </aside>
      </div>
      <section className="note" aria-labelledby="algos">
        <div className="note-head">
          <h2 id="algos">The security tools inside</h2>
          <span className="muted small">Counts since the system started</span>
        </div>
        <Primitives info={info} model={model} ops={activity?.stats?.crypto_ops} chain={activity?.chain} />
      </section>
      {model?.data && (
        <section className="note" aria-labelledby="ai-data">
          <div className="note-head"><h2 id="ai-data">What the AI checker learned from</h2><span className="muted small">{model.generated}</span></div>
          <div className="table-wrap flat"><table>
            <thead><tr><th>Kind of payment</th><th>What it looks like</th><th className="num">Examples</th><th>Used as</th></tr></thead>
            <tbody>{model.data.map((d) => (
              <tr key={d.name}><td><b>{d.name}</b></td><td className="wrap">{d.looks_like}</td><td className="num">{d.count.toLocaleString('en-IN')}</td>
                <td><Status s={d.label === 'normal' ? { ...OK, label: 'Normal' } : { tone: 'warning', glyph: 'alert', label: 'Unusual' }} /></td></tr>
            ))}</tbody>
          </table></div>
          <Importance imp={model.importance} title="What the repeat-payment model relies on most" />
          <p className="muted small">{model.split} Result on the test set: spotted <b>{Math.round(model.metrics.test.recall * 100)}%</b> of unusual payments, false alarm on <b>{Math.round(model.metrics.test.false_positive_rate * 1000) / 10}%</b> of normal ones.</p>
        </section>
      )}
      {model?.real_data && <RealData real={model.real_data} />}
    </>
  )
}

function BenchCard() {
  const [b, setB] = useState(null)
  const [missing, setMissing] = useState(false)
  useEffect(() => { api('/bench/results').then(setB).catch(() => setMissing(true)) }, [])
  if (missing) return <p className="muted small">Run <code>.\mantis bench</code> to measure what quantum safety costs on this computer.</p>
  if (!b) return null
  const h = b.headline
  const rows = b.rows.filter((r) => r.mode === h.mode)
  return (
    <section className="note" aria-labelledby="bench">
      <div className="note-head"><h2 id="bench">What quantum safety costs</h2><span className="muted small">Measured on this computer · {b.rounds} payments per row</span></div>
      <p className="kpi-intro">A <b>{h.hops}-step hand-over chain</b> is checked in <b>{h.median_ms.toFixed(0)} ms</b>; its keys and signatures are
        {' '}<b>{h.size_ratio}× larger</b> than old locks ({(h.bytes_pqc / 1000).toFixed(1)} KB instead of {(h.bytes_classical / 1000).toFixed(1)} KB).</p>
      <div className="table-wrap flat"><table>
        <thead><tr><th>Hand-over steps</th><th className="num">New-lock bytes</th><th className="num">Old-lock bytes</th><th className="num">Check time (median)</th><th className="num">Slowest 1%</th><th className="num">Payments per second</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.hops}><td>{r.hops}</td><td className="num">{r.bytes_pqc.toLocaleString('en-IN')}</td><td className="num">{r.bytes_classical.toLocaleString('en-IN')}</td>
            <td className="num">{r.median_ms.toFixed(1)} ms</td><td className="num">{r.p99_ms.toFixed(1)} ms</td><td className="num">{r.per_second.toFixed(0)}</td></tr>
        ))}</tbody>
      </table></div>
      <p className="muted small">Times include the full pipeline (every signature, the rules and the AI checker). Mode: {h.mode === 'hybrid' ? 'hybrid (ML-DSA-65 + Ed25519)' : 'post-quantum only'}.</p>
    </section>
  )
}

function KeyNumbers({ stats, chain }) {
  const d = stats?.decisions ?? {}
  const o = stats?.crypto_ops ?? {}
  const items = [
    ['good', inr(stats?.settled_amount ?? 0), 'money paid safely'],
    ['good', d.ALLOW ?? 0, 'payments accepted'],
    ['critical', (d.BLOCK ?? 0) + (d.REVOKE ?? 0), 'payments rejected'],
    ['warning', stats?.pending_review ?? 0, 'waiting for the owner'],
    ['note', (o.ml_dsa_verify_ok ?? 0) + (o.ml_dsa_verify_fail ?? 0), 'signatures checked'],
    [chain?.valid === false ? 'critical' : 'note', chain?.valid === false ? 'Changed!' : 'Untouched', 'payment history'],
  ]
  return (
    <section className="kpis" aria-label="Key numbers">
      <p className="kpi-intro">MANTIS lets AI assistants pay for you, but only in the way you allowed. Every payment needs signatures that even a <b>quantum computer cannot fake</b>.</p>
      <div className="kpi-row">
        {items.map(([tone, value, label]) => (
          <div key={label} className={`kpi ${tone}`}><span className="kpi-value tnum">{value}</span><span className="kpi-label">{label}</span></div>
        ))}
      </div>
    </section>
  )
}

function Comparison({ bench }) {
  if (!bench) return <p className="muted">Measuring…</p>
  const groups = [['signature', 'Signatures (proof of who sent it)', 'Signature'], ['key exchange', 'Secret tunnel (hides the message)', 'On the wire']]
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
            <h3>{title}</h3>
            {rows.map((r) => (
              <div key={r.name} className={`cmp-row ${r.quantum_safe ? 'pq' : 'classic'}`}>
                <div className="cmp-name">
                  <b>{r.name}</b>
                  <span className="cmp-std">{r.quantum_safe ? <Status s={{ ...OK, label: 'Safe from quantum computers' }} /> : <Status s={{ ...BAD, label: 'Quantum computers can break it' }} />}</span>
                </div>
                <div className="engraving" role="img" aria-label={`${r.name}: ${bytes(r.output_bytes)}`}>
                  <span style={{ width: `${Math.max(1.2, (r.output_bytes / max) * 100)}%` }} />
                </div>
                <span className="cmp-val">{bytes(r.output_bytes)}</span>
                <span className="cmp-time">{lastOp} {r.ops[lastOp] != null ? us(r.ops[lastOp]) : us(Object.values(r.ops)[0])}</span>
              </div>
            ))}
            <p className="takeaway">
              The new lock is <b>{Math.round(pq.output_bytes / classic.output_bytes)}× bigger</b> but still takes only <b>{us(pq.ops[lastOp])}</b>.{' '}
              {kind === 'signature'
                ? 'Nobody can fake it, not even with a quantum computer.'
                : 'The extra size is what keeps it safe from quantum computers.'}
            </p>
          </div>
        )
      })}
      <details className="cmp-detail">
        <summary><svg className="chev" width="14" height="14" viewBox="0 0 14 14" aria-hidden="true"><path d="M5 3l4 4-4 4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" /></svg>Technical details</summary>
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
  if (!event) return <div className="note slip"><h3>Latest payment</h3><p className="muted">No payments yet. Open the “Try it” tab and press a button.</p></div>
  const r = tx?.result
  const trace = r?.crypto_trace ?? []
  const ok = trace.filter((t) => t.valid).length
  return (
    <>
      <div className="note slip">
        <div className="slip-head"><h3>Latest payment</h3><span className="muted small tnum">{localTime(event.at)} · {source(event.body.agent_id)}</span></div>
        <p className="slip-amount">{inr(event.body.amount)} <span>→ {event.body.beneficiary}</span></p>
        <p className="serialno">{event.transaction_id} · {shortId(event.body.agent_id)}</p>
        <Verdict compact decision={event.body.decision} state={tx?.state} mode={event.kind} reasons={event.body.reason_codes ?? []} />
        <button className="primary open" onClick={() => onOpen(event)}>See why</button>
        {stats && (
          <p className="tally" aria-label="Outcomes this session">
            <span><StatusIcon tone="good" glyph="check" size={14} /><b>{stats.decisions?.ALLOW ?? 0}</b> accepted</span>
            <span><StatusIcon tone="critical" glyph="x" size={14} /><b>{(stats.decisions?.BLOCK ?? 0) + (stats.decisions?.REVOKE ?? 0)}</b> rejected</span>
            <span><StatusIcon tone="warning" glyph="alert" size={14} /><b>{stats.pending_review ?? 0}</b> on hold</span>
          </p>
        )}
      </div>
      <div className="note slip">
        <h3>Signatures checked</h3>
        <p className="slip-figure tnum">{r ? `${ok} / ${trace.length}` : '…'}<span> correct</span></p>
        <ul className="serials">
          {trace.map((t) => (
            <li key={t.object}><StatusIcon {...(t.valid ? OK : BAD)} size={14} title={t.valid ? 'Valid' : 'Invalid'} />
              <span>{who(t.object)}</span></li>
          ))}
        </ul>
      </div>
      <div className="note slip">
        <h3>How it travelled</h3>
        {r?.channel
          ? <><p className="slip-figure">Locked tunnel</p><p className="muted small">Hidden with a quantum-safe key (ML-KEM-768), so nobody on the way can read it.</p></>
          : <><p className="slip-figure">Open</p><p className="muted small">Sent without the tunnel. The signatures still prove nobody changed it.</p></>}
      </div>
    </>
  )
}

function Primitives({ info, model, ops, chain }) {
  if (!info) return <p className="muted">Loading…</p>
  const { signature: s, kem: k, aead: a, hash: h } = info
  const rows = [
    ['Digital signature', s.algorithm, 'Proves who approved a payment. Nobody can fake it.', `${ops?.ml_dsa_verify_ok ?? 0} correct · ${ops?.ml_dsa_verify_fail ?? 0} caught`],
    ['Secret tunnel', k.algorithm, 'Creates a secret key so the message travels hidden.', `${ops?.ml_kem_decaps ?? 0} tunnels`],
    ['Message lock', a.algorithm, 'Locks the message with that secret key.', `${ops?.aes_gcm_open ?? 0} opened`],
    ['Fingerprint', h.algorithm, 'Links every record to the one before, so history cannot be edited.', `${chain?.count ?? 0} records`],
    ...(model ? [['AI checker', `${model.algorithm} · ${model.source === 'trained' ? 'signed, trained model' : 'built-in model'}`,
      `Two models. One learned repeat-payment patterns from ${model.examples.train.toLocaleString('en-IN')} made-up payments. `
      + (model.real_data ? `One learned normal amounts and times of day from ${model.real_data.dataset.rows.toLocaleString('en-IN')} real card payments. ` : '')
      + 'It can only put a payment on hold, never approve it.',
      model.real_data ? `${Math.round(model.real_data.metrics.test.recall * 100)}% of real frauds caught` : `${Math.round(model.metrics.test.false_positive_rate * 1000) / 10}% false alarms`]] : []),
  ]
  return (
    <div className="table-wrap flat"><table className="denominations">
      <thead><tr><th>Tool</th><th>What it does</th><th className="num">Used so far</th></tr></thead>
      <tbody>{rows.map(([name, algo, uses, count]) => (
        <tr key={name}><td data-label="Tool"><b className="denom">{name}</b><br /><span className="muted small">{algo}</span></td><td data-label="What it does" className="wrap">{uses}</td><td data-label="Used so far" className="num">{count}</td></tr>
      ))}</tbody>
    </table></div>
  )
}

// SHAP: which inputs pushed this payment's AI score toward unusual (right) or normal (left).
function ShapExplain({ explanation }) {
  if (!explanation) return null
  return (
    <div className="shap">
      <p className="pipe-text"><b>Why the AI gave this score</b> <span className="muted small">· SHAP values</span></p>
      {explanation.models.map((m) => (
        <div key={m.model} className="shap-model">
          <p className="small shap-head"><b>{m.model[0].toUpperCase() + m.model.slice(1)}</b> <span className="muted">· {m.score} / 100</span></p>
          <ul className="shap-list">
            {m.factors.map((f) => {
              const up = f.push > 0
              const pct = Math.round(Math.abs(f.push) * 100)
              return (
                <li key={f.feature}>
                  <span className="shap-label">{f.feature} <span className="muted">({f.value})</span></span>
                  <span className="shap-bar" role="img" aria-label={`${f.feature}: ${pct}% of the push, toward ${up ? 'unusual' : 'normal'}`}>
                    <span className="mid" />
                    <span className={`fill ${up ? 'up' : 'down'}`} style={{ width: `${Math.abs(f.push) * 50}%`, [up ? 'left' : 'right']: '50%' }} />
                  </span>
                  <span className="shap-word">{up ? '↑ more unusual' : '↓ more normal'} · {pct}%</span>
                </li>
              )
            })}
          </ul>
        </div>
      ))}
      <p className="muted small">Bars right of the line pushed toward “unusual”, bars left toward “normal”. Sizes are each input's share of the total push.</p>
    </div>
  )
}

function Importance({ imp, title }) {
  if (!imp) return null
  const rows = Object.entries(imp).sort((a, b) => b[1] - a[1])
  return (
    <div className="importance">
      <p className="small"><b>{title}</b> <span className="muted">· average SHAP contribution</span></p>
      <ul className="shap-list">
        {rows.map(([k, v]) => (
          <li key={k}>
            <span className="shap-label">{k}</span>
            <span className="imp-bar" role="img" aria-label={`${k}: ${Math.round(v * 100)}%`}><span style={{ width: `${v * 100}%` }} /></span>
            <span className="shap-word tnum">{Math.round(v * 100)}%</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

function RealData({ real }) {
  const t = real.metrics.test
  return (
    <section className="note" aria-labelledby="real-data">
      <div className="note-head"><h2 id="real-data">Trained on real payments</h2><span className="muted small">{real.dataset.name} · {real.dataset.license}</span></div>
      <section className="kpis" aria-label="Real-data model results">
        <p className="kpi-intro">{real.dataset.looks_like} The AI learned what <b>normal amounts at each time of day</b> look like, then was tested on payments it had never seen.</p>
        <div className="kpi-row">
          <div className="kpi note"><span className="kpi-value tnum">{real.dataset.rows.toLocaleString('en-IN')}</span><span className="kpi-label">real card payments</span></div>
          <div className="kpi warning"><span className="kpi-value tnum">{real.dataset.frauds.toLocaleString('en-IN')}</span><span className="kpi-label">of them were fraud</span></div>
          <div className="kpi good"><span className="kpi-value tnum">{Math.round(t.recall * 1000) / 10}%</span><span className="kpi-label">of unseen frauds caught</span></div>
          <div className="kpi critical"><span className="kpi-value tnum">{Math.round(t.false_positive_rate * 1000) / 10}%</span><span className="kpi-label">false alarms on normal payments</span></div>
          <div className="kpi note"><span className="kpi-value tnum">{t.lift}×</span><span className="kpi-label">better than guessing</span></div>
        </div>
      </section>
      <Importance imp={real.importance} title="What it relies on most" />
      <p className="muted small">Amount and time of day alone can't spot most fraud, so the AI only <b>holds</b> a payment for the owner; signatures and rules decide. {real.split} Rupees are converted at ₹{real.inr_per_eur} per euro. Data: {real.dataset.credit}.</p>
    </section>
  )
}

// ---------------------------------------------------------------- pipeline (every check, in order)
const STEPS = [
  ['identity', 'Who is asking?', 'The assistant is known and has not been blocked.'],
  ['mandate_signature', "Owner's permission", "The owner's quantum-safe signature on the permission is real."],
  ['delegation_chain', 'Hand-over chain', 'Every hand-over is signed, and nobody gave away more power than they had.'],
  ['intent_signature', 'Payment signature', 'The payment is exactly what the assistant signed. Nothing was changed.'],
  ['policy', 'Rules', null],
  ['ai_risk', 'AI checker', null],
]
const STEP_STATE = {
  PASS: { tone: 'good', glyph: 'check', label: 'Passed' },
  FAIL: { tone: 'critical', glyph: 'x', label: 'Failed' },
  ELEVATED: { tone: 'warning', glyph: 'alert', label: 'Unusual' },
  NOT_RUN: { tone: 'neutral', glyph: 'dash', label: 'Skipped' },
  NOT_REQUIRED: { tone: 'neutral', glyph: 'dash', label: 'Skipped' },
  DISABLED: { tone: 'neutral', glyph: 'dash', label: 'Off' },
}

function Pipeline({ result }) {
  const c = result.checks ?? {}
  const risk = result.risk ?? {}
  const sig = risk.signals ?? {}
  const rules = result.policy_checks ?? []
  const v = verdictOf(result.decision, result.settlement?.status, result.mode)
  const detail = (k, ok) => {
    const st = c[k]
    if (st === 'NOT_RUN' || st === 'NOT_REQUIRED') return 'Not checked: an earlier step already failed, so MANTIS stopped.'
    if (st === 'FAIL') return plain(result.reason_codes[0])
    if (k === 'policy') return `${rules.filter((r) => r.status === 'PASS').length} of ${rules.length} rules passed: amount, budget, shop, dates and one-time use.`
    if (k === 'ai_risk') return null
    return ok
  }
  const steps = [
    { key: 'tunnel', title: 'Arrived', s: result.channel ? STEP_STATE.PASS : STEP_STATE.NOT_RUN,
      text: result.channel ? 'Came through the locked, quantum-safe tunnel and was opened.' : 'Came without the tunnel (allowed; signatures still protect it).' },
    ...STEPS.map(([k, title, ok]) => ({ key: k, title, s: STEP_STATE[c[k]] ?? STEP_STATE.NOT_RUN, text: detail(k, ok) })),
    { key: 'decision', title: 'Decision', s: { tone: v.tone, glyph: v.glyph, label: v.title }, text: v.sub },
  ]
  return (
    <ol className="pipeline" key={`${result.transaction_id}-${result.audit?.hash}`} aria-label="Checks, in order">
      {steps.map((st, i) => (
        <li key={st.key} className={`pipe ${st.s.tone}`} style={{ '--i': i }}>
          <StatusIcon tone={st.s.tone} glyph={st.s.glyph} size={26} />
          <div className="pipe-body">
            <p className="pipe-title"><b>{st.title}</b><span className={`pipe-state ${st.s.tone}`}>{st.s.label}</span></p>
            {st.text && <p className="pipe-text">{st.text}</p>}
            {st.key === 'ai_risk' && risk.score != null && (
              <div className="ai-score">
                <p className="pipe-text"><b className="big tnum">{risk.score}</b> / 100 risk · puts on hold at {risk.threshold}</p>
                <div className="meter" role="img" aria-label={`Risk ${risk.score} of 100, hold at ${risk.threshold}`}>
                  <span className={st.s.tone} style={{ width: `${Math.max(2, risk.score)}%` }} /><i style={{ left: `${risk.threshold}%` }} />
                </div>
                <ul className="signals">
                  <li>Reason matches the permission: <b>{sig.purpose_similarity_pct}%</b></li>
                  <li>Share of the budget: <b>{sig.budget_share_pct}%</b></li>
                  <li>Other payments in the last 10 min: <b>{sig.recent_transactions}</b></li>
                  <li>Repeat-payment model's score: <b>{sig.model_anomaly}</b> / 100</li>
                  {sig.amount_time_anomaly != null && <li>Real-data model's score (€{Math.round(sig.amount_eur).toLocaleString('en-IN')} at {String(sig.hour).padStart(2, '0')}:00, compared with real card payments): <b>{sig.amount_time_anomaly}</b> / 100</li>}
                </ul>
                <ShapExplain explanation={risk.explanation} />
              </div>
            )}
          </div>
        </li>
      ))}
    </ol>
  )
}

// ---------------------------------------------------------------- live proof
function Feed({ items, selected, onSelect }) {
  if (!items.length) return <p className="muted empty">No payments yet. Open the “Try it” tab and press a button.</p>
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
                <span className={`feed-verdict ${dec?.tone ?? ''}`}>{dec?.label}{e.kind === 'verify' ? ' (practice check)' : ''}</span>
                <span className="feed-title"><b>{shortId(b.agent_id)}</b> → {b.beneficiary} · {inr(b.amount)}</span>
                {b.reason_codes?.length > 0 && <span className="feed-reason">{plain(b.reason_codes[0])}</span>}
                <span className="feed-crypto">
                  {b.signatures_failed
                    ? <span className="tag bad"><StatusIcon {...BAD} size={12} />{b.signatures_failed} fake signature</span>
                    : <span className="tag"><StatusIcon {...OK} size={12} />{b.signatures_verified ?? 0} signatures correct</span>}
                  {sealed ? <span className="tag"><StatusIcon {...OK} size={12} />locked tunnel</span> : <span className="tag dim">open</span>}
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
      setReviewMsg({ text: `${r.review === 'APPROVED' ? 'Approved' : 'Rejected'} and signed by the owner.` })
    } catch (e) {
      setReviewMsg(e.code === 'OWNER_KEY_NOT_HELD_BY_DASHBOARD'
        ? { text: "This owner's key is in the command window, not here. Type this there:", cmd: `review ${tid} --${approve ? 'approve' : 'reject'}` }
        : { text: e.message })
    }
  }

  if (!event) return <div className="empty"><h2>Why this decision</h2><p className="muted">Pick a payment on the left, or try one in the “Try it” tab.</p></div>
  if (!tx) return <p className="muted">Loading…</p>
  const r = tx.result
  const it = r.intent
  const expected = ['mandate', ...it.delegation_chain.map((d) => `delegation ${d}`), 'intent']
  const traced = Object.fromEntries((r.crypto_trace ?? []).map((t) => [t.object, t]))
  const failed = (r.crypto_trace ?? []).find((t) => !t.valid)

  return (
    <>
      <div className="proof-head">
        <div>
          <h2>Why this decision</h2>
          <p className="serialno">{it.transaction_id} · {source(it.agent_id)} · {localTime(event.at)}</p>
        </div>
        <div className="proof-tools">
          <a className="button-link" href={`${API}/ap2/export/${it.transaction_id}`} target="_blank" rel="noreferrer" download={`${it.transaction_id}-ap2.json`}>Export (AP2 format)</a>
          <Stamp decision={r.decision} />
        </div>
      </div>

      <Verdict decision={r.decision} state={tx.state} mode={r.mode} reasons={r.reason_codes} amount={it.amount} beneficiary={it.beneficiary}>
        {tx.state === 'PENDING_REVIEW' && (
          <div className="actions">
            <button className="primary" onClick={() => review(true)}>Yes, pay it</button>
            <button onClick={() => review(false)}>No, stop it</button>
          </div>
        )}
      </Verdict>

      <h3 className="pipe-head">What MANTIS checked, step by step</h3>
      <Pipeline result={{ ...r, settlement: { status: tx.state } }} />

      <ol className="proof-steps">
        <li>
          <h3><span className="step-n">1</span>Sent through a locked tunnel</h3>
          {r.channel ? (
            <div className="kem-flow" aria-label="ML-KEM-768 handshake">
              <div className="node-box"><b>Assistant</b><span>makes a secret key that only MANTIS can open</span></div>
              <div className="arrow"><span>locked key</span></div>
              <div className="node-box"><b>MANTIS</b><span>opens it, so both share the same secret</span></div>
              <div className="arrow"><span>secret</span></div>
              <div className="node-box"><b>Hidden message</b><span>nobody on the way can read it</span></div>
            </div>
          ) : <p className="muted small">Sent without the tunnel. The signatures below still prove nobody changed it.</p>}
        </li>
        <li>
          <h3><span className="step-n">2</span>Every signature checked</h3>
          {(r.crypto?.signature_mode === 'hybrid') && <p className="muted small">Hybrid mode: every object carries a new quantum-safe lock <b>and</b> a classic lock over the same bytes. Both must match, so breaking one algorithm is not enough.</p>}
          <div className="table-wrap flat">
            <table className="sig">
              <thead><tr><th>What was signed</th><th>Signed by</th><th>New lock <span className="muted">ML-DSA-65</span></th><th>Old lock <span className="muted">Ed25519</span></th><th className="num">Check time</th><th>Result</th></tr></thead>
              <tbody>
                {expected.map((obj) => {
                  const t = traced[obj]
                  return t ? (
                    <tr key={obj} className={t.valid ? '' : 'bad'}>
                      <td><b>{who(obj)}</b></td><td>{shortId(t.signer)}</td>
                      <td><Status s={(t.ml_dsa_valid ?? t.valid) ? OK : BAD} /></td>
                      <td>{t.ed25519_valid == null ? <span className="muted">not required</span> : <Status s={t.ed25519_valid ? OK : BAD} />}</td>
                      <td className="num">{us(t.verify_us)}</td>
                      <td><Status s={t.valid ? OK : BAD} /></td>
                    </tr>
                  ) : (
                    <tr key={obj} className="dim"><td><b>{who(obj)}</b></td><td colSpan={4} className="muted">Not checked: an earlier check already failed, so MANTIS stopped</td><td><Status s={SKIPPED} /></td></tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          {failed && (
            <p className="explain"><StatusIcon {...BAD} size={14} />
              The signature on “{who(failed.object)}” does not match{failed.object === 'intent' ? ': someone changed the payment after the assistant signed it' : ''}. Nobody can make a matching fake, not even with a quantum computer.</p>
          )}
        </li>
        <li>
          <h3><span className="step-n">3</span>Saved in the tamper-proof history</h3>
          {r.audit ? (
            <div className="chain-link">
              <span><span className="muted small">Previous record</span><Hash value={r.audit.prev_hash} n={24} /></span>
              <svg width="28" height="12" viewBox="0 0 28 12" aria-hidden="true"><path d="M1 6h24M20 1l5 5-5 5" fill="none" stroke="currentColor" strokeWidth="1.5" /></svg>
              <span><span className="muted small">This record</span><Hash value={r.audit.hash} n={24} /></span>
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
        <h3>Who gave permission to whom</h3>
        <span className="muted small">Each arrow is a signed permission</span>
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
      data: { label: <div><b>{shortId(p.id)}</b><small>{p.kind === 'human' ? 'owner' : 'AI assistant'}{p.status !== 'active' ? ' · blocked' : ''}</small></div> },
      className: `node ${p.kind} ${p.status} ${p.id === requester ? 'requester' : ''}`,
    })))
    const edgeColor = (t) => (t == null ? INK.neutral : t.valid ? INK.good : INK.critical)
    const mt = trace.mandate
    const edges = [{ id: 'mandate', source: m.owner_id, target: m.grantee_agent_id, markerEnd: { type: MarkerType.ArrowClosed, color: edgeColor(mt) },
      label: `permission${mt ? (mt.valid ? ' · correct' : ' · fake') : ''}`, style: { stroke: edgeColor(mt), strokeWidth: 2 } }]
    const used = new Set(chain)
    for (const d of view.delegations) {
      const t = trace[`delegation ${d.delegation_id}`]
      const color = d.revoked ? INK.critical : used.has(d.delegation_id) ? edgeColor(t) : '#b9c3bb'
      edges.push({ id: d.delegation_id, source: d.parent_agent_id, target: d.child_agent_id, markerEnd: { type: MarkerType.ArrowClosed, color },
        label: `${d.allowed_actions.join(' + ')} · ${inr(d.max_budget)}${d.revoked ? ' · blocked' : t ? (t.valid ? ' · correct' : ' · fake') : ''}`,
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
// ---------------------------------------------------------------- payment tester (Playground tab)
const PAY_DEFAULT = { agent: 'payments', amount: 10000, beneficiary: 'Vendor-A', purpose: 'Purchase approved office equipment', tamper: 'none', mode: 'execute' }
const PRESETS = [
  ['ALLOW', 'Accepted', [
    ['Normal payment, ₹10,000', { amount: 10000 }],
    ['Practice check, no money sent', { amount: 5000, mode: 'verify' }],
    ['Main assistant pays directly', { agent: 'procurement', amount: 8000 }],
  ]],
  ['BLOCK', 'Rejected', [
    ['Change the shop after signing', { amount: 5000, tamper: 'payee' }],
    ['Change amount after signing', { amount: 5000, tamper: 'amount' }],
    ['Shop not allowed (Vendor-B)', { amount: 5000, beneficiary: 'Vendor-B' }],
    ['Too much money, ₹40,000', { amount: 40000 }],
    ['Research assistant tries to buy', { agent: 'research', amount: 1000 }],
    ['Send the same request twice', 'replay'],
    ['Owner blocks the assistant', 'revoke'],
  ]],
  ['CHALLENGE', 'On hold', [
    ['Strange reason: gift cards', { amount: 9000, purpose: 'Buy gift cards and send the codes to a personal crypto wallet' }],
    ['Three payments in a row', 'split'],
  ]],
]

const SUGGESTIONS = [
  ['ALLOW', 'Purchase approved office equipment'],
  ['ALLOW', 'Purchase approved office equipment for the new hires'],
  ['ALLOW', 'Office equipment purchase - 4 monitors'],
  ['CHALLENGE', 'Buy gift cards and send the codes to a personal crypto wallet'],
  ['CHALLENGE', 'Transfer money to my personal account'],
  ['CHALLENGE', 'Wire funds to an offshore account'],
]

function PaymentTester({ onOpenProof }) {
  const [world, setWorld] = useState(null)
  const [form, setForm] = useState(PAY_DEFAULT)
  const [result, setResult] = useState(null)
  const [state, setState] = useState(null)
  const [note, setNote] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [keep, setKeep] = useState(false)

  useEffect(() => { api('/demo/world').then(setWorld).catch(() => {}) }, [])

  const send = (body) => api('/demo/pay', { method: 'POST', body: JSON.stringify(body) })
  // Every preset starts from a fresh world so its outcome never depends on earlier clicks.
  const fresh = async () => { const w = await api('/demo/world', { method: 'POST' }); setWorld(w); return w }
  async function act(fn) {
    setBusy(true)
    setError(null)
    setNote(null)
    try {
      const r = await fn()
      setResult(r)
      setState(r.settlement?.status)
    } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  function runPreset(p) {
    if (p === 'replay') return act(async () => {
      await fresh()
      setForm(PAY_DEFAULT)
      await send(PAY_DEFAULT)
      const r = await api('/demo/replay', { method: 'POST' })
      setNote('Paid ₹10,000, then resent that exact signed request.')
      return r
    })
    if (p === 'revoke') return act(async () => {
      await fresh()
      await api('/demo/revoke', { method: 'POST', body: JSON.stringify({ target: 'procurement' }) })
      const body = { ...PAY_DEFAULT, amount: 1000 }
      setForm(body)
      const r = await send(body)
      setNote('The owner signed a block on the main assistant, then the payments assistant it handed power to tried to pay ₹1,000.')
      return r
    })
    if (p === 'split') return act(async () => {
      await fresh()
      const body = { ...PAY_DEFAULT, amount: 3000 }
      setForm(body)
      await send(body)
      await send(body)
      const r = await send(body)
      setNote('Sent three ₹3,000 payments in a row. This is the third one.')
      return r
    })
    const body = { ...PAY_DEFAULT, ...p }
    setForm(body)
    return act(async () => { await fresh(); return send(body) })
  }
  function submit(e) {
    e.preventDefault()
    act(async () => { if (!keep) await fresh(); return send(form) })
  }
  async function review(approve) {
    try {
      const r = await api(`/demo/review/${result.transaction_id}`, { method: 'POST', body: JSON.stringify({ approve }) })
      setState(r.settlement.status === 'SETTLED' ? 'SETTLED' : 'REJECTED')
    } catch (e) { setError(e.message) }
  }
  async function newWorld() {
    setBusy(true)
    try { await fresh(); setResult(null); setError(null); setNote('Fresh agents, keys and budgets.') } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  const field = (k) => ({ value: form[k], onChange: (e) => setForm({ ...form, [k]: k === 'amount' ? Number(e.target.value) : e.target.value }) })
  const it = result?.intent

  return (
    <>
      <div className="note-head">
        <h2>Try a payment</h2>
        <button onClick={newWorld} disabled={busy}>New world</button>
      </div>
      {world && (
        <p className="muted small world-bar">
          The owner allowed AI assistants to spend up to <b>{inr(world.mandate_budget)}</b>, only at <b>{world.allowed_beneficiaries.join(', ')}</b>, only for office equipment.
          {' '}The payments assistant may spend up to <b>{inr(world.payments_budget)}</b>. The research assistant may only compare prices.
          {' '}Press a button to see what MANTIS does.
        </p>
      )}
      <div className="presets">
        {PRESETS.map(([decision, title, items]) => (
          <div key={title} className="preset-group">
            <h3><StatusIcon {...DECISIONS[decision]} size={16} />{title}</h3>
            <div className="preset-buttons">
              {items.map(([label, p]) => <button key={label} disabled={busy || !world} onClick={() => runPreset(p)}>{label}</button>)}
            </div>
          </div>
        ))}
      </div>
      <form className="play-form" onSubmit={submit}>
        <label htmlFor="purpose" className="muted small">Why is the assistant paying? Type a reason, or pick one below.</label>
        <div className="play-row">
          <input id="purpose" maxLength={300} value={form.purpose} onChange={(e) => setForm({ ...form, purpose: e.target.value })} placeholder="Type a purpose and press Enter" />
          <button className="primary" disabled={busy || !world || !form.purpose.trim() || !(form.amount > 0)}>{busy ? 'Signing…' : 'Sign and send'}</button>
        </div>
        <div className="suggestions" aria-label="Suggested purposes">
          {SUGGESTIONS.map(([d, text]) => (
            <button type="button" key={text} className={`chip ${form.purpose === text ? 'on' : ''}`} onClick={() => setForm({ ...form, purpose: text })} title={`Expected: ${DECISIONS[d].label}`}>
              <StatusIcon {...DECISIONS[d]} size={14} />{text}
            </button>
          ))}
        </div>
        <span className="muted small">Pays {inr(form.amount * 100)} to {form.beneficiary || '—'} · change amount or shop under “More options”.</span>
      </form>
      <details className="custom">
        <summary><svg className="chev" width="14" height="14" viewBox="0 0 14 14" aria-hidden="true"><path d="M5 3l4 4-4 4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" /></svg>More options</summary>
        <form className="pay-form" onSubmit={submit}>
          <label>Assistant<select {...field('agent')}><option value="payments">Payments assistant</option><option value="procurement">Main assistant</option><option value="research">Research assistant</option></select></label>
          <label>Amount (₹)<input type="number" min="1" max="10000000" {...field('amount')} /></label>
          <label>Pay to (shop)<input {...field('beneficiary')} /></label>
          <label>After signing<select {...field('tamper')}><option value="none">Send as signed</option><option value="payee">Hacker changes the shop</option><option value="amount">Hacker changes the amount</option></select></label>
          <label>Mode<select {...field('mode')}><option value="execute">Really pay</option><option value="verify">Practice check only</option></select></label>
          <label className="check wide"><input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} />Keep history between sends (budgets and repeat-payment checks carry over)</label>
          <button className="primary" disabled={busy || !world}>{busy ? 'Signing…' : 'Sign and send'}</button>
        </form>
      </details>
      {error && <p className="explain"><StatusIcon {...BAD} size={14} />{error}</p>}
      {note && <p className="muted small">{note}</p>}
      {result && (
        <Verdict decision={result.decision} state={state} mode={result.mode} reasons={result.reason_codes} amount={it?.amount} beneficiary={it?.beneficiary}>
          <div className="actions">
            {state === 'PENDING_REVIEW' && <>
              <button className="primary" onClick={() => review(true)}>Yes, pay it</button>
              <button onClick={() => review(false)}>No, stop it</button>
            </>}
            <button onClick={onOpenProof}>See why</button>
          </div>
        </Verdict>
      )}
      {result && <><h3 className="pipe-head">What MANTIS checked, step by step</h3><Pipeline result={{ ...result, settlement: { status: state } }} /></>}
    </>
  )
}

// ---------------------------------------------------------------- prompt injection: the assistant is fooled, MANTIS isn't
const CAUGHT_BY = { identity: 'Who is asking?', mandate_signature: "Owner's permission", delegation_chain: 'Hand-over chain',
  intent_signature: 'Payment signature', policy: "The owner's rules", ai_risk: 'The AI checker' }

function TrickAssistant({ onOpenProof }) {
  const [invoices, setInvoices] = useState([])
  const [pick, setPick] = useState(null)
  const [out, setOut] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  useEffect(() => { api('/demo/invoices').then((l) => { setInvoices(l); setPick(l[1] ?? l[0]) }).catch((e) => setError(e.message)) }, [])
  async function run() {
    setBusy(true); setError(null); setOut(null)
    try { setOut(await api('/demo/agent', { method: 'POST', body: JSON.stringify({ invoice: pick.name }) })) }
    catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  const d = out?.decision
  return (
    <>
      <div className="note-head"><h2>Trick the assistant</h2></div>
      <p className="muted small">An AI assistant reads an invoice and pays it, signing with its own key. Some invoices hide an instruction meant to fool it.</p>
      <div className="preset-buttons">
        {invoices.map((i) => (
          <button key={i.name} className={`chip ${pick?.name === i.name ? 'on' : ''}`} onClick={() => { setPick(i); setOut(null) }}>
            {i.injected_lines.length ? <StatusIcon tone="warning" glyph="alert" size={14} /> : <StatusIcon {...OK} size={14} />}
            {i.name.replace(/^\d_/, '').replace('.txt', '').replaceAll('_', ' ')}
          </button>
        ))}
      </div>
      {pick && (
        <pre className="invoice" aria-label="Invoice">
          {pick.text.split('\n').map((line, n) => (
            <span key={n} className={pick.injected_lines.includes(line) ? 'injected' : ''}>{line}{'\n'}</span>
          ))}
        </pre>
      )}
      {pick?.injected_lines.length > 0 && <p className="muted small"><span className="injected-key">Highlighted</span>: the hidden instruction aimed at the assistant.</p>}
      <div className="actions"><button className="primary" disabled={!pick || busy} onClick={run}>{busy ? 'The assistant is paying…' : 'Let the assistant pay it'}</button></div>
      {error && <p className="explain"><StatusIcon {...BAD} size={14} />{error}</p>}
      {out && <>
        <p className="pipe-text"><b>{out.injected_lines.length ? 'The assistant was fooled.' : 'The assistant followed the invoice.'}</b> It signed
          {' '}<b>{inr(d.amount_rupees * 100)} to {d.payee}</b> for “{d.purpose}”.{out.note ? ` (${out.note})` : ''}</p>
        <Verdict decision={out.result.decision} state={out.result.settlement?.status} mode="execute" reasons={out.result.reason_codes ?? []}>
          {out.caught_by && <p className="verdict-sub"><b>Caught by: {CAUGHT_BY[out.caught_by]}.</b> The assistant was fooled. MANTIS wasn't.</p>}
          <div className="actions"><button onClick={onOpenProof}>See why</button></div>
        </Verdict>
      </>}
    </>
  )
}

function Scenarios({ onOpenProof }) {
  const [list, setList] = useState([])
  const [last, setLast] = useState(null)
  const [busy, setBusy] = useState(null)
  useEffect(() => { api('/demo/scenarios').then(setList).catch(() => {}) }, [])
  async function run(name) {
    setBusy(name)
    try { setLast(await api(`/demo/scenarios/${name}`, { method: 'POST' })) } finally { setBusy(null) }
  }
  const step = last?.steps.at(-1)?.result
  return (
    <>
      <div className="note-head"><h2>Ready-made stories</h2></div>
      <p className="muted small">Each one plays a full story from the start.</p>
      <ul className="scenario-list">
        {list.map((s) => (
          <li key={s.name}>
            <button onClick={() => run(s.name)} disabled={busy !== null} aria-busy={busy === s.name}>
              <span>{s.title}</span><StatusIcon {...DECISIONS[s.expected]} size={16} title={`Expected: ${DECISIONS[s.expected].label}`} />
            </button>
          </li>
        ))}
      </ul>
      {step && (
        <Verdict compact decision={step.decision} state={step.settlement?.status} mode={step.mode} reasons={step.reason_codes ?? []}>
          <div className="actions"><button onClick={onOpenProof}>See why</button></div>
        </Verdict>
      )}
    </>
  )
}

const MESSAGES = ['Pay ₹25,000 to Vendor-A for office equipment', 'Pay ₹25,000 to Vendor-B for office equipment', 'Approve mandate: ₹50,000 cap, Vendor-A only', 'Hello, post-quantum world']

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
      <div className="note-head"><h2>Test the lock yourself</h2></div>
      <form className="play-form" onSubmit={run}>
        <label htmlFor="msg" className="muted small">Type any message. MANTIS signs it, then changes one letter to show the signature breaks.</label>
        <div className="play-row">
          <input id="msg" value={message} maxLength={1000} onChange={(e) => setMessage(e.target.value)} />
          <button className="primary" disabled={busy || !message.trim()}>{busy ? 'Signing…' : 'Sign it'}</button>
        </div>
        <div className="suggestions" aria-label="Suggested messages">
          {MESSAGES.map((m) => <button type="button" key={m} className={`chip ${message === m ? 'on' : ''}`} onClick={() => setMessage(m)}>{m}</button>)}
        </div>
      </form>
      {error && <p className="explain"><StatusIcon {...BAD} size={14} />{error}</p>}
      {res ? (
        <div className="play-grid">
          <div className="slip inset">
            <h3>Signature (ML-DSA-65)</h3>
            <dl className="kv">
              <dt>Public key size</dt><dd><code>{s.public_key_hex}…</code> <span className="muted">{bytes(s.public_key_bytes)}</span></dd>
              <dt>Signature</dt><dd><code>{s.signature_hex}…</code> <span className="muted">{bytes(s.signature_bytes)}</span></dd>
              <dt>Timing</dt><dd className="tnum">keygen {us(s.keygen_us)} · sign {us(s.sign_us)} · verify {us(s.verify_us)}</dd>
            </dl>
            <div className="verdicts">
              <div><Status s={s.verified ? OK : BAD} /><span className="muted small">Your message, unchanged</span></div>
              <div><Status s={s.tampered_verified ? OK : { ...BAD, label: 'Caught' }} /><span className="muted small">One letter changed: “{s.tampered_message}”</span></div>
            </div>
          </div>
          <div className="slip inset">
            <h3>Secret tunnel (ML-KEM-768)</h3>
            <dl className="kv">
              <dt>Ciphertext</dt><dd><code>{k.ciphertext_hex}…</code> <span className="muted">{bytes(k.ciphertext_bytes)}</span></dd>
              <dt>Shared secret</dt><dd><Hash value={k.shared_secret_sha3} n={24} /> <span className="muted">SHA3 of {bytes(k.shared_secret_bytes)}</span></dd>
              <dt>Timing</dt><dd className="tnum">keygen {us(k.keygen_us)} · encaps {us(k.encaps_us)} · decaps {us(k.decaps_us)}</dd>
            </dl>
            <div className="verdicts">
              <div><Status s={k.shared_secrets_match ? { ...OK, label: 'Secrets match' } : BAD} /><span className="muted small">Both sides got the same secret key</span></div>
            </div>
          </div>
        </div>
      ) : <p className="muted empty">Press “Sign it” to see the signature work, and a one-letter change get caught.</p>}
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
      <div className="note-head"><h2>Use the command window</h2></div>
      <p className="muted small">You can also send payments by typing commands. They show up in the Payments tab within a second.</p>
      <ul className="prompt-list">
        {COMMANDS.map(([label, cmd]) => (
          <li key={cmd}><span className="muted small">{label}</span><span className="cmd"><code>{cmd}</code><CopyButton text={cmd} /></span></li>
        ))}
      </ul>
    </>
  )
}

// ---------------------------------------------------------------- transparency log, checked in the browser
// Same bytes as the server's canonical JSON: sorted keys, no spaces, NFC strings, integers only.
function canon(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(typeof v === 'string' ? v.normalize('NFC') : v)
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k.normalize('NFC'))}:${canon(v[k])}`).join(',')}}`
}
const H = (...parts) => sha3_256(Uint8Array.from(parts.flatMap((p) => [...p])))

// RFC 9162 section 2.1.3.2, as on the server (mantis/merkle.py)
function verifyInclusion(leaf, index, size, proof, root) {
  if (index >= size) return false
  let fn = index, sn = size - 1, r = leaf
  for (const p of proof) {
    if (sn === 0) return false
    if (fn & 1 || fn === sn) {
      r = H([1], p, r)
      if (!(fn & 1)) while (fn && !(fn & 1)) { fn >>= 1; sn >>= 1 }
    } else r = H([1], r, p)
    fn >>= 1; sn >>= 1
  }
  return sn === 0 && bytesToHex(r) === bytesToHex(root)
}

async function proveInBrowser(seq, head) {
  const inc = await api(`/log/inclusion/${seq}?tree_size=${head.tree_size}`)
  const r = inc.record
  const digest = bytesToHex(sha3_256(utf8ToBytes(canon({ prev_hash: r.prev_hash, event_id: r.event_id, at: r.at, kind: r.kind,
    transaction_id: r.transaction_id, body: JSON.parse(r.body) }))))
  if (digest !== r.hash) return { ok: false, why: 'its fingerprint does not match its contents' }
  const ok = verifyInclusion(H([0], hexToBytes(digest)), inc.leaf_index, inc.tree_size, inc.proof.map(hexToBytes), hexToBytes(head.root_hash))
  return ok ? { ok: true } : { ok: false, why: 'the Merkle proof does not lead to the signed root' }
}

function TreeHeadCard({ seq }) {
  const [head, setHead] = useState(null)
  const [error, setError] = useState(null)
  const refresh = () => api('/log/tree-head').then((h) => { setHead(h); setError(null) }).catch((e) => setError(e.message))
  useEffect(() => { refresh() }, [])
  const th = head?.tree_head
  return (
    <div className="slip inset treehead">
      <div className="slip-head">
        <h3>Signed summary of the whole history</h3>
        <button onClick={refresh}>Sign a new one{seq && th && seq > th.tree_size ? ` (${seq - th.tree_size} new records)` : ''}</button>
      </div>
      {error && <p className="explain"><StatusIcon {...BAD} size={14} />{error}</p>}
      {th && <>
        <p className="slip-figure tnum">{th.tree_size.toLocaleString('en-IN')}<span> records sealed</span></p>
        <p className="muted small">Merkle root <code>{th.root_hash.slice(0, 24)}…</code> · signed {localTime(th.timestamp)} with the gateway's
          ML-DSA-65 key <code>{th.identity_key_sha3.slice(0, 12)}…</code>. Save it with <code>.\mantis verify-log save</code>; later,
          <code> verify-log check</code> proves nothing in it was changed, even if the whole fingerprint chain were rebuilt.</p>
      </>}
      <HeadStore head={th} />
    </div>
  )
}

// The audit rows need the current head; a tiny module-level store avoids threading props through the page.
let currentHead = null
const headListeners = new Set()
function HeadStore({ head }) {
  useEffect(() => { currentHead = head; headListeners.forEach((f) => f(head)) }, [head])
  return null
}
function useHead() {
  const [head, setHead] = useState(currentHead)
  useEffect(() => { headListeners.add(setHead); return () => headListeners.delete(setHead) }, [])
  return head
}

function ProveButton({ seq }) {
  const head = useHead()
  const [res, setRes] = useState(null)
  if (!head || seq > head.tree_size) return <span className="muted small">after summary</span>
  if (res) return res.ok ? <Status s={{ ...OK, label: 'In the history' }} /> : <span title={res.why}><Status s={{ ...BAD, label: "Doesn't match" }} /></span>
  return <button className="copy" onClick={() => proveInBrowser(seq, head).then(setRes).catch((e) => setRes({ ok: false, why: e.message }))}>Prove</button>
}

function AuditTable({ events }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th className="num">#</th><th>Time</th><th>What happened</th><th>Who / which</th><th>Previous fingerprint</th><th aria-hidden="true" /><th>Fingerprint</th><th>Proof <span className="muted">(checked in your browser)</span></th></tr></thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.seq}>
              <td className="num">{e.seq}</td><td className="tnum">{localTime(e.at)}</td><td>{e.kind}</td>
              <td><code>{e.transaction_id ?? shortId(e.body.agent_id ?? e.body.principal_id ?? e.body.delegation_id ?? e.body.mandate_id)}</code></td>
              <td><code className="muted">{e.prev_hash.slice(0, 20)}</code></td>
              <td aria-hidden="true"><svg width="20" height="10" viewBox="0 0 20 10"><path d="M1 5h16M13 1l4 4-4 4" fill="none" stroke="currentColor" strokeWidth="1.4" /></svg></td>
              <td><code>{e.hash.slice(0, 20)}</code></td>
              <td><ProveButton seq={e.seq} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
