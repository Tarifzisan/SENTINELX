import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'

async function api(path, options) {
  const res = await fetch('/api' + path, options)
  if (!res.ok) throw new Error(`Request to ${path} failed (${res.status})`)
  return res.json()
}

const when = t => new Date(t).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' })
const Badge = ({ kind }) => <span className={`badge ${kind.toLowerCase()}`}>{kind}</span>

function Incident({ item, save }) {
  const [note, setNote] = useState('')
  async function add(e) {
    e.preventDefault()
    if (note.trim() && await save(item.id, { note })) setNote('')
  }
  return (
    <article>
      <header>
        <Badge kind={item.severity} />
        <h3>{item.title}</h3>
        <select aria-label="Status" value={item.status} onChange={e => save(item.id, { status: e.target.value })}>
          {['Open', 'Investigating', 'Closed'].map(s => <option key={s}>{s}</option>)}
        </select>
      </header>
      <ol className="chain">
        <li><b>Attack began</b><span>{when(item.first_seen)}</span><span>{item.failed_attempts} failed logins from {item.src_ip}</span></li>
        <li className="breach"><b>Attacker logged in</b><span>{when(item.compromised_at)}</span><span>{item.users.join(', ')} on {item.hosts.join(', ')}</span></li>
      </ol>
      <p className="tags">MITRE ATT&amp;CK {item.mitre.map(m => <code key={m}>{m}</code>)}</p>
      <ul className="notes">{item.notes.map((n, i) => <li key={i}><time>{when(n.created)}</time>{n.text}</li>)}</ul>
      <p><a href={`/api/incidents/${item.id}/report`} download>Download report</a></p>
      <form onSubmit={add}>
        <input value={note} maxLength={2000} aria-label="Analyst note" placeholder="Write what you checked or found" onChange={e => setNote(e.target.value)} />
        <button disabled={!note.trim()}>Add note</button>
      </form>
    </article>
  )
}

function Table({ rows, columns, empty }) {
  if (!rows.length) return <p className="empty">{empty}</p>
  return (
    <div className="scroll"><table>
      <thead><tr>{columns.map(([, label]) => <th key={label}>{label}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => (
        <tr key={i}>{columns.map(([key, label, show]) => <td key={label}>{show ? show(r[key]) : r[key]}</td>)}</tr>
      ))}</tbody>
    </table></div>
  )
}

function App() {
  const [data, setData] = useState({ incidents: [], alerts: [], events: [], coverage: [] })
  const [tab, setTab] = useState('incidents')
  const [message, setMessage] = useState('')

  async function load() {
    try {
      const [incidents, alerts, events, coverage] = await Promise.all(['/incidents', '/alerts', '/events', '/coverage'].map(p => api(p)))
      setData({ incidents, alerts, events, coverage })
    } catch (e) {
      setMessage(`Cannot reach the API. Check that uvicorn is running. ${e.message}`)
    }
  }
  useEffect(() => { load() }, [])

  async function upload(e) {
    const input = e.target
    if (!input.files[0]) return
    const body = new FormData()
    body.append('file', input.files[0])
    try {
      const r = await api('/logs', { method: 'POST', body })
      setMessage(`${r.parsed} events read, ${r.stored} new`)
      await load()
    } catch (err) {
      setMessage(err.message)
    }
    input.value = ''
  }

  async function demo(method) {
    try {
      const r = await api('/simulate', { method })
      setMessage(method === 'POST' ? `Simulated attack from ${r.src_ip}: ${r.events} events added` : `${r.removed} simulated events removed`)
      await load()
    } catch (err) {
      setMessage(err.message)
    }
  }

  async function save(id, change) {
    try {
      await api(`/incidents/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(change) })
      await load()
      return true
    } catch (err) {
      setMessage(err.message)
      return false
    }
  }

  const stats = [
    ['Unresolved incidents', data.incidents.filter(i => i.status !== 'Closed').length, 'danger'],
    ['Alerts', data.alerts.length, 'warn'],
    [data.events.length === 100 ? 'Latest events shown' : 'Events', data.events.length, ''],
  ]

  return (
    <>
      <div className="top">
        <h1>SentinelX</h1>
        <div className="actions">
          <button onClick={() => demo('POST')}>Simulate attack</button>
          <button onClick={() => demo('DELETE')}>Clear simulation</button>
          <label className="upload">Upload log file<input type="file" onChange={upload} /></label>
        </div>
      </div>
      <main>
        <p role="status">{message}</p>
        <dl className="stats">{stats.map(([label, n, tone]) => <div key={label} className={n ? tone : ''}><dt>{label}</dt><dd>{n}</dd></div>)}</dl>
        <nav>{Object.keys(data).map(t => <button key={t} aria-pressed={tab === t} onClick={() => setTab(t)}>{t}</button>)}</nav>
        {tab === 'incidents' && (data.incidents.length
          ? data.incidents.toSorted((a, b) => b.compromised_at.localeCompare(a.compromised_at)).map(i => <Incident key={i.id} item={i} save={save} />)
          : <p className="empty">No incidents. Upload a log file to check for attacks.</p>)}
        {tab === 'alerts' && <Table rows={data.alerts} empty="No alerts yet." columns={[
          ['severity', 'Severity', v => <Badge kind={v} />], ['rule', 'Rule'], ['src_ip', 'Source IP'],
          ['count', 'Attempts'], ['mitre', 'MITRE'], ['last_seen', 'Last seen', when]]} />}
        {tab === 'events' && <Table rows={data.events} empty="No events yet." columns={[
          ['timestamp', 'Time', when], ['host', 'Host'], ['user', 'User'], ['src_ip', 'Source IP'],
          ['outcome', 'Result', v => <Badge kind={v} />]]} />}
        {tab === 'coverage' && <>
          <p>MITRE ATT&amp;CK techniques that have a detection rule. Highlighted ones raised an alert.</p>
          <div className="matrix">{data.coverage.map(c => (
            <div key={c.rule} className={c.alerts ? 'hit' : ''}>
              <span>{c.tactic}</span>
              <b>{c.technique}</b>
              <code>{c.id}</code>
              <span>{c.alerts ? `${c.alerts} alert${c.alerts > 1 ? 's' : ''}` : 'No alerts yet'}</span>
            </div>
          ))}</div>
        </>}
      </main>
    </>
  )
}

createRoot(document.getElementById('root')).render(<App />)
