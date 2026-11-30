import { useEffect, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { Activity, ShieldAlert, Server, Radio, RefreshCw, ShieldCheck, LockKeyhole } from 'lucide-react';
import { request } from './services/api';

type Summary = { total_events: number; total_alerts: number; open_alerts: number; critical_alerts: number; platform: string };
type Alert = { id: number; title: string; description: string; severity: string; status: string; source_ip: string | null; risk_score: number; event_count: number };

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('sentinel_token') || '');
  const [email, setEmail] = useState('admin@sentinel.local');
  const [password, setPassword] = useState('');
  const [summary, setSummary] = useState<Summary | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  async function load(t = token) {
    setLoading(true); setError('');
    try {
      const [s, a] = await Promise.all([request('/dashboard/summary', t), request('/alerts', t)]);
      setSummary(s); setAlerts(a);
    } catch (e) { setError(e instanceof Error ? e.message : 'Unable to load Sentinel API'); }
    finally { setLoading(false); }
  }
  async function login(e: FormEvent) {
    e.preventDefault(); setError('');
    try {
      const base = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1';
      const res = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) });
      if (!res.ok) throw new Error('Login failed. Check credentials and API availability.');
      const data = await res.json(); localStorage.setItem('sentinel_token', data.access_token); setToken(data.access_token); await load(data.access_token);
    } catch (err) { setError(err instanceof Error ? err.message : 'Login failed'); }
  }
  useEffect(() => { if (token) void load(token); }, []);
  if (!token) return <main className="login-wrap"><form className="login-card" onSubmit={login}><div className="brand-mark"><ShieldCheck size={30} /></div><p className="eyebrow">SECURITY OPERATIONS PLATFORM</p><h1>Sentinel</h1><p className="muted">Sign in to your security workspace.</p><label>Email<input value={email} onChange={e => setEmail(e.target.value)} type="email" required /></label><label>Password<input value={password} onChange={e => setPassword(e.target.value)} type="password" required /></label>{error && <p className="error">{error}</p>}<button className="primary">Sign in <LockKeyhole size={16} /></button><p className="hint">Configure the bootstrap administrator credentials in your backend environment.</p></form></main>;
  return <div className="shell"><aside className="sidebar"><div className="brand"><ShieldCheck /><span>SENTINEL</span></div><p className="nav-label">WORKSPACE</p><div className="nav active"><Activity size={17} /> Overview</div><div className="nav"><Radio size={17} /> Security events</div><div className="nav"><ShieldAlert size={17} /> Alerts <b>{summary?.open_alerts || 0}</b></div><div className="nav"><Server size={17} /> Assets</div><div className="sidebar-bottom"><span className="online-dot" /> API connection workspace</div></aside><main className="content"><header><div><p className="eyebrow">SECURITY OPERATIONS CENTER</p><h1>Overview</h1><p className="muted">Monitor your environment and investigate security activity.</p></div><div className="header-actions"><span className="status"><i /> {summary?.platform || 'connecting'}</span><button className="icon-button" onClick={() => void load()} aria-label="Refresh"><RefreshCw size={17} /></button><button className="logout" onClick={() => { localStorage.removeItem('sentinel_token'); setToken(''); }}>Sign out</button></div></header>{error && <div className="notice">{error}</div>}<section className="metrics"><Metric title="Security events" value={summary?.total_events ?? '—'} icon={<Activity />} note="Events ingested" /><Metric title="Total alerts" value={summary?.total_alerts ?? '—'} icon={<ShieldAlert />} note="Detection output" /><Metric title="Open alerts" value={summary?.open_alerts ?? '—'} icon={<Radio />} note="Require review" /><Metric title="Critical alerts" value={summary?.critical_alerts ?? '—'} icon={<ShieldAlert />} note="High-priority signals" danger /></section><section className="panel"><div className="panel-head"><div><p className="eyebrow">THREAT DETECTION</p><h2>Recent alerts</h2></div><span className="muted">{loading ? 'Refreshing…' : `${alerts.length} records`}</span></div>{alerts.length === 0 ? <div className="empty"><ShieldCheck size={30} /><h3>No alerts to review</h3><p>Ingest security events to exercise the detection engine.</p></div> : <div className="table-wrap"><table><thead><tr><th>DETECTION</th><th>SOURCE IP</th><th>SEVERITY</th><th>RISK</th><th>STATUS</th></tr></thead><tbody>{alerts.map(a => <tr key={a.id}><td><strong>{a.title}</strong><small>{a.description}</small></td><td>{a.source_ip || '—'}</td><td><span className={`severity ${a.severity}`}>{a.severity}</span></td><td>{a.risk_score}/100</td><td>{a.status}</td></tr>)}</tbody></table></div>}</section><footer>Sentinel Security Monitor <span>Defensive monitoring · Authorized environments only</span></footer></main></div>;
}
function Metric({ title, value, icon, note, danger = false }: { title: string; value: string | number; icon: ReactNode; note: string; danger?: boolean }) {
  return <article className="metric"><div className="metric-top"><span>{title}</span><i className={danger ? 'danger' : ''}>{icon}</i></div><strong>{value}</strong><small>{note}</small></article>;
}
