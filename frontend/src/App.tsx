import { useEffect, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import {
  Activity, AlertTriangle, Check, ClipboardList, FileText, LayoutDashboard,
  LockKeyhole, LogOut, Plus, RefreshCw, Server, ShieldAlert, ShieldCheck,
  ToggleLeft, ToggleRight, UploadCloud,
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
type User = { id: number; email: string; role: 'admin' | 'analyst' | 'viewer' | 'auditor' };
type Row = Record<string, unknown>;
type AlertRow = Row & { id: number; status: string; title: string; severity: string };
type RuleRow = Row & { id: number; enabled: boolean; name: string };
type IncidentRow = Row & { id: number; status: string; title: string };

const sections: { id: Section; label: string; icon: ReactNode; endpoint?: string }[] = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard size={17} /> },
  { id: 'events', label: 'Security events', icon: <Activity size={17} />, endpoint: '/events?limit=100' },
  { id: 'alerts', label: 'Alerts', icon: <ShieldAlert size={17} />, endpoint: '/alerts?limit=100' },
  { id: 'assets', label: 'Assets', icon: <Server size={17} />, endpoint: '/assets?limit=100' },
  { id: 'incidents', label: 'Incidents', icon: <ClipboardList size={17} />, endpoint: '/incidents?limit=100' },
  { id: 'rules', label: 'Detection rules', icon: <ShieldCheck size={17} />, endpoint: '/rules' },
  { id: 'audit', label: 'Audit logs', icon: <FileText size={17} />, endpoint: '/audit-logs?limit=100' },
];

const emptyForm = {
  event_type: 'authentication_failure', source_ip: '192.0.2.45', username: '',
  hostname: 'lab-workstation-01', severity: 'medium', message: 'Synthetic failed authentication',
  asset_hostname: '', asset_ip: '', asset_os: 'Linux', asset_criticality: 'medium',
  asset_owner: '', incident_title: '', incident_description: '', incident_severity: 'high',
  incident_assignee: '',
};

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('sentinel_token') || '');
  const [email, setEmail] = useState('admin@sentinel.local');
  const [password, setPassword] = useState('');
  const [user, setUser] = useState<User | null>(null);
  const [section, setSection] = useState<Section>('overview');
  const [summary, setSummary] = useState<Summary | null>(null);
  const [alerts, setAlerts] = useState<AlertRow[]>([]);
  const [rows, setRows] = useState<Row[]>([]);
  const [form, setForm] = useState(emptyForm);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  const canOperate = user?.role === 'admin' || user?.role === 'analyst';
  const isAdmin = user?.role === 'admin';

  async function loadOverview(activeToken = token) {
    const [summaryData, alertData] = await Promise.all([
      request<Summary>('/dashboard/summary', activeToken),
      request<AlertRow[]>('/alerts?limit=8', activeToken),
    ]);
    setSummary(summaryData);
    setAlerts(alertData);
  }

  async function loadSection(nextSection = section, activeToken = token) {
    if (nextSection === 'overview') {
      await loadOverview(activeToken);
      setRows([]);
      return;
    }
    const endpoint = sections.find(item => item.id === nextSection)?.endpoint;
    if (!endpoint) return;
    setRows(await request<Row[]>(endpoint, activeToken));
  }

  async function refresh() {
    if (!token) return;
    setLoading(true);
    setError('');
    try {
      await loadSection(section);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to load Sentinel data';
      setError(message);
      if (message.includes('Invalid or expired') || message.includes('inactive or does not exist')) signOut();
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (!token) return;
    let active = true;
    request<User>('/auth/me', token)
      .then(currentUser => { if (active) setUser(currentUser); })
      .catch(() => { if (active) signOut(); });
    return () => { active = false; };
  }, [token]);

  useEffect(() => {
    if (token) void refresh();
  }, [token, section]);

  async function login(event: FormEvent) {
    event.preventDefault();
    setError('');
    setLoading(true);
    try {
      const data = await request<{ access_token: string }>('/auth/login', undefined, {
        method: 'POST', body: { email, password },
      });
      localStorage.setItem('sentinel_token', data.access_token);
      setToken(data.access_token);
      const currentUser = await request<User>('/auth/me', data.access_token);
      setUser(currentUser);
      setPassword('');
      await loadOverview(data.access_token);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setLoading(false);
    }
  }

  function signOut() {
    localStorage.removeItem('sentinel_token');
    setToken('');
    setUser(null);
    setSummary(null);
    setAlerts([]);
    setRows([]);
  }

  function updateForm(key: keyof typeof emptyForm, value: string) {
    setForm(current => ({ ...current, [key]: value }));
  }

  async function submitRecord(event: FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      if (section === 'events') {
        await request('/events/ingest', token, {
          method: 'POST',
          body: {
            event_type: form.event_type,
            source_ip: form.source_ip || null,
            username: form.username || null,
            hostname: form.hostname || null,
            severity: form.severity,
            source: 'sentinel-dashboard',
            message: form.message,
            event_timestamp: new Date().toISOString(),
            raw_data: { generated_by: 'sentinel-dashboard', synthetic: true },
          },
        });
        setNotice('Security event ingested and detection rules evaluated.');
      } else if (section === 'assets') {
        await request('/assets', token, {
          method: 'POST',
          body: {
            hostname: form.asset_hostname,
            ip_address: form.asset_ip || null,
            operating_system: form.asset_os || null,
            criticality: form.asset_criticality,
            owner: form.asset_owner || null,
          },
        });
        setNotice('Asset created successfully.');
        setForm(current => ({ ...current, asset_hostname: '', asset_ip: '', asset_owner: '' }));
      } else if (section === 'incidents') {
        await request('/incidents', token, {
          method: 'POST',
          body: {
            title: form.incident_title,
            description: form.incident_description,
            severity: form.incident_severity,
            assignee: form.incident_assignee || null,
          },
        });
        setNotice('Incident created successfully.');
        setForm(current => ({ ...current, incident_title: '', incident_description: '', incident_assignee: '' }));
      }
      await loadSection(section);
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save record');
    } finally {
      setSaving(false);
    }
  }

  async function generateDemoBurst() {
    setSaving(true);
    setError('');
    setNotice('');
    try {
      const sourceIp = '192.0.2.45';
      for (let index = 0; index < 5; index += 1) {
        await request('/events/ingest', token, {
          method: 'POST',
          body: {
            event_type: 'authentication_failure',
            source_ip: sourceIp,
            username: `demo-user-${index + 1}`,
            hostname: 'lab-workstation-01',
            severity: 'medium',
            source: 'sentinel-demo-generator',
            message: 'Synthetic failed login for local detection testing',
            event_timestamp: new Date(Date.now() + index).toISOString(),
            raw_data: { synthetic: true, scenario: 'password-spray-demo' },
          },
        });
      }
      setNotice('Five synthetic authentication failures were ingested. Refreshing alerts.');
      await loadSection('events');
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo event generation failed');
    } finally {
      setSaving(false);
    }
  }

  async function changeAlertStatus(row: AlertRow, status: string) {
    try {
      await request(`/alerts/${row.id}`, token, { method: 'PATCH', body: { status } });
      setNotice(`Alert #${row.id} moved to ${status.replaceAll('_', ' ')}.`);
      await refresh();
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update alert');
    }
  }

  async function toggleRule(row: RuleRow) {
    try {
      await request(`/rules/${row.id}?enabled=${!row.enabled}`, token, { method: 'PATCH' });
      setNotice(`Detection rule "${row.name}" ${row.enabled ? 'disabled' : 'enabled'}.`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update detection rule');
    }
  }

  async function changeIncidentStatus(row: IncidentRow, status: string) {
    try {
      await request(`/incidents/${row.id}`, token, { method: 'PATCH', body: { status } });
      setNotice(`Incident #${row.id} updated.`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update incident');
    }
  }

  if (!token) {
    return (
      <main className="login-wrap">
        <form className="login-card" onSubmit={login}>
          <div className="brand-mark"><ShieldCheck size={30} /></div>
          <p className="eyebrow">SECURITY OPERATIONS PLATFORM</p>
          <h1>Sentinel</h1>
          <p className="muted">Sign in to your local security workspace.</p>
          <label>Email<input value={email} onChange={event => setEmail(event.target.value)} type="email" required /></label>
          <label>Password<input value={password} onChange={event => setPassword(event.target.value)} type="password" required /></label>
          {error && <p className="error">{error}</p>}
          <button className="primary" type="submit" disabled={loading}>{loading ? 'Signing in…' : 'Sign in'} <LockKeyhole size={16} /></button>
          <p className="hint">Use the administrator credentials created during local setup.</p>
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
          <button key={item.id} className={`nav ${section === item.id ? 'active' : ''}`} onClick={() => { setSection(item.id); setError(''); setNotice(''); }}>
            {item.icon}<span>{item.label}</span>
            {item.id === 'alerts' && <b>{summary?.open_alerts || 0}</b>}
          </button>
        ))}
        <div className="sidebar-bottom"><span className="online-dot" /> Local API · {user?.role}</div>
      </aside>

      <main className="content">
        <header>
          <div>
            <p className="eyebrow">SECURITY OPERATIONS CENTER</p>
            <h1>{current?.label}</h1>
            <p className="muted">{user?.email} · Monitor and investigate security activity.</p>
          </div>
          <div className="header-actions">
            <span className="status"><i /> {summary?.platform || 'connected'}</span>
            <button className="icon-button" onClick={() => void refresh()} aria-label="Refresh" title="Refresh"><RefreshCw size={17} /></button>
            <button className="logout" onClick={signOut}><LogOut size={15} /> Sign out</button>
          </div>
        </header>

        {error && <div className="notice error"><AlertTriangle size={16} /> {error}</div>}
        {notice && <div className="notice success"><Check size={16} /> {notice}</div>}

        {section === 'overview' ? (
          <>
            <section className="metrics">
              <Metric title="Security events" value={summary?.total_events ?? '—'} icon={<Activity />} note="Events ingested" />
              <Metric title="Total alerts" value={summary?.total_alerts ?? '—'} icon={<ShieldAlert />} note="Detection output" />
              <Metric title="Open alerts" value={summary?.open_alerts ?? '—'} icon={<ClipboardList />} note="Require review" />
              <Metric title="Critical alerts" value={summary?.critical_alerts ?? '—'} icon={<AlertTriangle />} note="High-priority signals" danger />
            </section>
            <DataPanel
              title="Recent alerts"
              loading={loading}
              rows={alerts}
              empty="No alerts yet. Ingest synthetic security events to exercise the detection engine."
              canOperate={canOperate}
              isAdmin={isAdmin}
              onAlertStatus={changeAlertStatus}
              onRuleToggle={toggleRule}
              onIncidentStatus={changeIncidentStatus}
            />
          </>
        ) : (
          <>
            {canOperate && section === 'events' && (
              <div className="toolbar">
                <button className="secondary" onClick={() => void generateDemoBurst()} disabled={saving}><UploadCloud size={15} /> {saving ? 'Generating…' : 'Generate 5 synthetic failures'}</button>
              </div>
            )}
            {canOperate && ['events', 'assets', 'incidents'].includes(section) && (
              <RecordForm section={section} form={form} updateForm={updateForm} onSubmit={submitRecord} saving={saving} />
            )}
            <DataPanel
              title={current?.label || 'Records'}
              loading={loading}
              rows={rows}
              empty="No records available for this view."
              canOperate={canOperate}
              isAdmin={isAdmin}
              onAlertStatus={changeAlertStatus}
              onRuleToggle={toggleRule}
              onIncidentStatus={changeIncidentStatus}
            />
          </>
        )}
        <footer>Sentinel Security Monitor <span>Local defensive monitoring · Authorized environments only</span></footer>
      </main>
    </div>
  );
}

function RecordForm({
  section, form, updateForm, onSubmit, saving,
}: {
  section: Section;
  form: typeof emptyForm;
  updateForm: (key: keyof typeof emptyForm, value: string) => void;
  onSubmit: (event: FormEvent) => void;
  saving: boolean;
}) {
  return (
    <form className="record-form" onSubmit={onSubmit}>
      <div className="form-title"><Plus size={17} /><strong>{section === 'events' ? 'Ingest a security event' : section === 'assets' ? 'Register an asset' : 'Create an incident'}</strong></div>
      {section === 'events' && (
        <div className="form-grid">
          <Field label="Event type"><input value={form.event_type} onChange={e => updateForm('event_type', e.target.value)} required /></Field>
          <Field label="Source IP"><input value={form.source_ip} onChange={e => updateForm('source_ip', e.target.value)} /></Field>
          <Field label="Username"><input value={form.username} onChange={e => updateForm('username', e.target.value)} /></Field>
          <Field label="Hostname"><input value={form.hostname} onChange={e => updateForm('hostname', e.target.value)} /></Field>
          <Field label="Severity"><select value={form.severity} onChange={e => updateForm('severity', e.target.value)}><Options values={['low','medium','high','critical']} /></select></Field>
          <Field label="Message"><input value={form.message} onChange={e => updateForm('message', e.target.value)} /></Field>
        </div>
      )}
      {section === 'assets' && (
        <div className="form-grid">
          <Field label="Hostname"><input value={form.asset_hostname} onChange={e => updateForm('asset_hostname', e.target.value)} required /></Field>
          <Field label="IP address"><input value={form.asset_ip} onChange={e => updateForm('asset_ip', e.target.value)} /></Field>
          <Field label="Operating system"><input value={form.asset_os} onChange={e => updateForm('asset_os', e.target.value)} /></Field>
          <Field label="Criticality"><select value={form.asset_criticality} onChange={e => updateForm('asset_criticality', e.target.value)}><Options values={['low','medium','high','critical']} /></select></Field>
          <Field label="Owner"><input value={form.asset_owner} onChange={e => updateForm('asset_owner', e.target.value)} /></Field>
        </div>
      )}
      {section === 'incidents' && (
        <div className="form-grid">
          <Field label="Title"><input value={form.incident_title} onChange={e => updateForm('incident_title', e.target.value)} required minLength={3} /></Field>
          <Field label="Severity"><select value={form.incident_severity} onChange={e => updateForm('incident_severity', e.target.value)}><Options values={['low','medium','high','critical']} /></select></Field>
          <Field label="Assignee"><input value={form.incident_assignee} onChange={e => updateForm('incident_assignee', e.target.value)} /></Field>
          <Field label="Description"><input value={form.incident_description} onChange={e => updateForm('incident_description', e.target.value)} /></Field>
        </div>
      )}
      <button className="primary compact" type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save record'}</button>
    </form>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="field"><span>{label}</span>{children}</label>;
}

function Options({ values }: { values: string[] }) {
  return <>{values.map(value => <option key={value} value={value}>{value}</option>)}</>;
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

function DataPanel({
  title, rows, loading, empty, canOperate, isAdmin, onAlertStatus, onRuleToggle, onIncidentStatus,
}: {
  title: string; rows: Row[]; loading: boolean; empty: string; canOperate: boolean; isAdmin: boolean;
  onAlertStatus: (row: AlertRow, status: string) => void;
  onRuleToggle: (row: RuleRow) => void;
  onIncidentStatus: (row: IncidentRow, status: string) => void;
}) {
  const columns = rows.length ? Object.keys(rows[0]).filter(key => !['raw_data', 'details', 'alert_ids'].includes(key)) : [];
  const showActions = rows.length > 0 && ((canOperate && title === 'Alerts') || (isAdmin && title === 'Detection rules') || (canOperate && title === 'Incidents'));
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
            <thead><tr>{columns.map(column => <th key={column}>{column.replaceAll('_', ' ').toUpperCase()}</th>)}{showActions && <th>ACTIONS</th>}</tr></thead>
            <tbody>{rows.map((row, index) => (
              <tr key={String(row.id ?? index)}>
                {columns.map(column => <td key={column}>{formatValue(row[column])}</td>)}
                {showActions && <td className="actions-cell">
                  {title === 'Alerts' && (
                    <button className="table-action" onClick={() => onAlertStatus(row as AlertRow, (row.status === 'resolved' || row.status === 'false_positive') ? 'new' : 'resolved')}>
                      {(row.status === 'resolved' || row.status === 'false_positive') ? 'Reopen' : 'Resolve'}
                    </button>
                  )}
                  {title === 'Detection rules' && (
                    <button className="table-action" onClick={() => onRuleToggle(row as RuleRow)}>
                      {row.enabled ? <><ToggleRight size={15} /> Disable</> : <><ToggleLeft size={15} /> Enable</>}
                    </button>
                  )}
                  {title === 'Incidents' && row.status !== 'resolved' && row.status !== 'closed' && (
                    <button className="table-action" onClick={() => onIncidentStatus(row as IncidentRow, row.status === 'open' ? 'investigating' : 'resolved')}>
                      {row.status === 'open' ? 'Investigate' : 'Resolve'}
                    </button>
                  )}
                </td>}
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
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}
