import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'

async function api(path, options) {
  const res = await fetch('/api' + path, options)
  if (!res.ok) throw new Error(`${path} failed (${res.status})`)
  return res.json()
}

function Table({ title, rows, columns, empty }) {
  return (
    <section>
      <h2>{title}</h2>
      {rows.length === 0 ? <p>{empty}</p> : (
        <div className="scroll"><table>
          <thead><tr>{columns.map(c => <th key={c}>{c.replaceAll('_', ' ')}</th>)}</tr></thead>
          <tbody>{rows.map((r, i) => (
            <tr key={i}>{columns.map(c => (
              <td key={c} className={c === 'severity' ? r[c] : ''}>{[].concat(r[c]).join(', ')}</td>
            ))}</tr>
          ))}</tbody>
        </table></div>
      )}
    </section>
  )
}

function Incident({ item, save }) {
  const [note, setNote] = useState('')
  return (
    <article>
      <h3><span className="critical">{item.severity}</span> {item.title}</h3>
      <p>{item.src_ip} → {item.users.join(', ')} on {item.hosts.join(', ')} · {item.mitre.join(', ')} · {item.compromised_at}</p>
      <label>Status <select value={item.status} onChange={e => save(item.id, { status: e.target.value })}>
        {['Open', 'Investigating', 'Closed'].map(s => <option key={s}>{s}</option>)}
      </select></label>
      <ul>{item.notes.map((n, i) => <li key={i}><small>{n.created}</small> {n.text}</li>)}</ul>
      <input value={note} maxLength={2000} placeholder="Analyst note" onChange={e => setNote(e.target.value)} />
      <button disabled={!note.trim()} onClick={async () => { if (await save(item.id, { note })) setNote('') }}>Add note</button>
    </article>
  )
}

function App() {
  const [data, setData] = useState({ incidents: [], alerts: [], events: [] })
  const [message, setMessage] = useState('')

  async function load() {
    try {
      const [incidents, alerts, events] = await Promise.all(['/incidents', '/alerts', '/events'].map(p => api(p)))
      setData({ incidents, alerts, events })
    } catch (e) {
      setMessage(`Cannot reach the API. Is uvicorn running? ${e.message}`)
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
      setMessage(`Parsed ${r.parsed}, newly stored ${r.stored}`)
      await load()
    } catch (err) {
      setMessage(err.message)
    }
    input.value = ''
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

  return (
    <main>
      <h1>SentinelX</h1>
      <label>Upload log file <input type="file" onChange={upload} /></label>
      <p role="status">{message}</p>
      <div className="cards">
        {Object.entries(data).map(([name, rows]) => <div key={name}><b>{rows.length}</b>{name}</div>)}
      </div>
      <section>
        <h2>Incidents</h2>
        {data.incidents.length === 0 && <p>No incidents</p>}
        {data.incidents.map(i => <Incident key={i.id} item={i} save={save} />)}
      </section>
      <Table title="Alerts" rows={data.alerts} empty="No alerts"
        columns={['severity', 'rule', 'src_ip', 'count', 'mitre', 'last_seen']} />
      <Table title="Recent events (latest 100)" rows={data.events} empty="No events yet"
        columns={['timestamp', 'host', 'user', 'src_ip', 'outcome']} />
    </main>
  )
}

createRoot(document.getElementById('root')).render(<App />)
