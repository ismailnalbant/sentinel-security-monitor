import { useEffect, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import {
  Activity, AlertTriangle, ClipboardList, FileText, LayoutDashboard,
  LockKeyhole, LogOut, RefreshCw, Server, ShieldAlert, ShieldCheck,
} from 'lucide-react';
import { request } from './services/api';

type Section = 'overview' | 'events' | 'alerts' | 'assets' | 'incidents' | 'rules' | 'audit';
type Summary = {
  total_events: number;
  total_alerts: number;
  open_alerts: number;
  critical_alerts: number;
  platform: string;
};
type Alert = {
  id: number;
  title: string;
  description: string;
  severity: string;
  status: string;
  source_ip: string | null;
  risk_score: number;
  event_count: number;
};
type Row = Record<string, unknown>;

const sections: { id: Section; label: string; icon: ReactNode; endpoint?: string }[] = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard size={17} /> },
  { id: 'events', label: 'Security events', icon: <Activity size={17} />, endpoint: '/events?limit=100' },
  { id: 'alerts', label: 'Alerts', icon: <ShieldAlert size={17} />, endpoint: '/alerts?limit=100' },
  { id: 'assets', label: 'Assets', icon: <Server size={17} />, endpoint: '/assets?limit=100' },
  { id: 'incidents', label: 'Incidents', icon: <ClipboardList size={17} />, endpoint: '/incidents?limit=100' },
  { id: 'rules', label: 'Detection rules', icon: <ShieldCheck size={17} />, endpoint: '/rules' },
  { id: 'audit', label: 'Audit logs', icon: <FileText size={17} />, endpoint: '/audit-logs?limit=100' },
];

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('sentinel_token') || '');
  const [email, setEmail] = useState('admin@sentinel.local');
  const [password, setPassword] = useState('');
  const [section, setSection] = useState<Section>('overview');
  const [summary, setSummary] = useState<Summary | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [rows, setRows] = useState<Row[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function loadOverview(activeToken = token) {
    const [summaryData, alertData] = await Promise.all([
      request('/dashboard/summary', activeToken),
      request('/alerts?limit=8', activeToken),
    ]);
    setSummary(summaryData as Summary);
    setAlerts(alertData as Alert[]);
  }

  async function loadSection(nextSection = section, activeToken = token) {
    if (nextSection === 'overview') {
      await loadOverview(activeToken);
      setRows([]);
      return;
    }
    const endpoint = sections.find(item => item.id === nextSection)?.endpoint;
    if (!endpoint) return;
    const result = await request(endpoint, activeToken);
    setRows(result as Row[]);
  }

  async function refresh() {
    setLoading(true);
    setError('');
    try {
      await loadSection(section);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load data from Sentinel API');
    } finally {
      setLoading(false);
    }
  }

  async function login(event: FormEvent) {
    event.preventDefault();
    setError('');
    try {
      const base = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1';
      const response = await fetch(`${base}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });
      if (!response.ok) throw new Error('Login failed. Check credentials and API availability.');
      const data = await response.json();
      localStorage.setItem('sentinel_token', data.access_token);
      setToken(data.access_token);
      await loadOverview(data.access_token);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    }
  }

  useEffect(() => {
    if (!token) return;
    void refresh();
  }, [token, section]);

  function signOut() {
    localStorage.removeItem('sentinel_token');
    setToken('');
    setSummary(null);
    setAlerts([]);
    setRows([]);
  }

  if (!token) {
    return (
      <main className="login-wrap">
        <form className="login-card" onSubmit={login}>
          <div className="brand-mark"><ShieldCheck size={30} /></div>
          <p className="eyebrow">SECURITY OPERATIONS PLATFORM</p>
          <h1>Sentinel</h1>
          <p className="muted">Sign in to your security workspace.</p>
          <label>Email<input value={email} onChange={event => setEmail(event.target.value)} type="email" required /></label>
          <label>Password<input value={password} onChange={event => setPassword(event.target.value)} type="password" required /></label>
          {error && <p className="error">{error}</p>}
          <button className="primary" type="submit">Sign in <LockKeyhole size={16} /></button>
          <p className="hint">Use the bootstrap administrator credentials configured in the backend environment.</p>
        </form>
      </main>
    );
  }

  const current = sections.find(item => item.id === section);

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><ShieldCheck /><span>SENTINEL</span></div>
        <p className="nav-label">SECURITY WORKSPACE</p>
        {sections.map(item => (
          <button key={item.id} className={`nav ${section === item.id ? 'active' : ''}`} onClick={() => setSection(item.id)}>
            {item.icon}<span>{item.label}</span>
            {item.id === 'alerts' && <b>{summary?.open_alerts || 0}</b>}
          </button>
        ))}
        <div className="sidebar-bottom"><span className="online-dot" /> API connection workspace</div>
      </aside>

      <main className="content">
        <header>
          <div>
            <p className="eyebrow">SECURITY OPERATIONS CENTER</p>
            <h1>{current?.label}</h1>
            <p className="muted">Monitor your environment and investigate security activity.</p>
          </div>
          <div className="header-actions">
            <span className="status"><i /> {summary?.platform || 'connected'}</span>
            <button className="icon-button" onClick={() => void refresh()} aria-label="Refresh" title="Refresh"><RefreshCw size={17} /></button>
            <button className="logout" onClick={signOut}><LogOut size={15} /> Sign out</button>
          </div>
        </header>

        {error && <div className="notice"><AlertTriangle size={16} /> {error}</div>}
        {section === 'overview' ? (
          <>
            <section className="metrics">
              <Metric title="Security events" value={summary?.total_events ?? '—'} icon={<Activity />} note="Events ingested" />
              <Metric title="Total alerts" value={summary?.total_alerts ?? '—'} icon={<ShieldAlert />} note="Detection output" />
              <Metric title="Open alerts" value={summary?.open_alerts ?? '—'} icon={<ClipboardList />} note="Require review" />
              <Metric title="Critical alerts" value={summary?.critical_alerts ?? '—'} icon={<AlertTriangle />} note="High-priority signals" danger />
            </section>
            <DataPanel title="Recent alerts" loading={loading} rows={alerts as unknown as Row[]} empty="No alerts to review. Ingest synthetic security events to exercise detection rules." />
          </>
        ) : (
          <DataPanel title={current?.label || 'Records'} loading={loading} rows={rows} empty="No records available for this view." />
        )}
        <footer>Sentinel Security Monitor <span>Defensive monitoring · Authorized environments only</span></footer>
      </main>
    </div>
  );
}

function Metric({ title, value, icon, note, danger = false }: { title: string; value: string | number; icon: ReactNode; note: string; danger?: boolean }) {
  return (
    <article className="metric">
      <div className="metric-top"><span>{title}</span><i className={danger ? 'danger' : ''}>{icon}</i></div>
      <strong>{value}</strong>
      <small>{note}</small>
    </article>
  );
}

function DataPanel({ title, rows, loading, empty }: { title: string; rows: Row[]; loading: boolean; empty: string }) {
  const columns = rows.length ? Object.keys(rows[0]).filter(key => !['raw_data', 'details', 'alert_ids'].includes(key)) : [];
  return (
    <section className="panel">
      <div className="panel-head">
        <div><p className="eyebrow">SENTINEL DATA</p><h2>{title}</h2></div>
        <span className="muted">{loading ? 'Refreshing…' : `${rows.length} records`}</span>
      </div>
      {rows.length === 0 ? (
        <div className="empty"><ShieldCheck size={30} /><h3>Nothing to display</h3><p>{empty}</p></div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead><tr>{columns.map(column => <th key={column}>{column.replaceAll('_', ' ').toUpperCase()}</th>)}</tr></thead>
            <tbody>{rows.map((row, index) => (
              <tr key={String(row.id ?? index)}>
                {columns.map(column => <td key={column}>{formatValue(row[column])}</td>)}
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}
