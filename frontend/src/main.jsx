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

  return (
    <main>
      <h1>SentinelX</h1>
      <label>Upload log file <input type="file" onChange={upload} /></label>
      <p role="status">{message}</p>
      <div className="cards">
        {Object.entries(data).map(([name, rows]) => <div key={name}><b>{rows.length}</b>{name}</div>)}
      </div>
      <Table title="Incidents" rows={data.incidents} empty="No incidents"
        columns={['severity', 'title', 'src_ip', 'users', 'hosts', 'mitre', 'compromised_at']} />
      <Table title="Alerts" rows={data.alerts} empty="No alerts"
        columns={['severity', 'rule', 'src_ip', 'count', 'mitre', 'last_seen']} />
      <Table title="Recent events (latest 100)" rows={data.events} empty="No events yet"
        columns={['timestamp', 'host', 'user', 'src_ip', 'outcome']} />
    </main>
  )
}

createRoot(document.getElementById('root')).render(<App />)
