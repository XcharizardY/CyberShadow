// Personal preferences and account settings for the signed-in user.
import { useEffect, useState } from 'react';
import { call } from '../api';
import { Icon, type IconName } from '../icons';
import { McpTokens } from './McpTokens';
import { PasswordSettings } from './PasswordSettings';

type Props = { ai: any; status: any; reload: () => Promise<void>; isAdmin: boolean; notificationsEnabled: boolean; onNotificationsChange: (enabled: boolean) => Promise<void> };
type Section = 'account' | 'ai' | 'tokens' | 'deployment' | 'notifications';

const SECTIONS: { id: Section; label: string; detail: string; icon: IconName }[] = [
  { id: 'account', label: 'Account', detail: 'Password and sign-ins', icon: 'Lock' },
  { id: 'ai', label: 'AI provider', detail: 'Personal provider keys', icon: 'Cpu' },
  { id: 'tokens', label: 'MCP tokens', detail: 'Connected clients', icon: 'Key' },
  { id: 'deployment', label: 'Deployment', detail: 'Runtime and privacy', icon: 'Shield' },
  { id: 'notifications', label: 'Notifications', detail: 'Company chat alerts', icon: 'Chat' },
];

function PanelLoading() {
  return (
    <section className="panel">
      <p className="empty">
        <span className="spinner" aria-hidden="true" /> Loading settings…
      </p>
    </section>
  );
}

function DisabledAi() {
  return (
    <section className="panel">
      <header className="panel-head">
        <span className="panel-icon">
          <Icon name="Cpu" size={18} />
        </span>
        <div>
          <h2>Personal AI provider keys are disabled</h2>
          <p className="muted">
            This deployment answers with the administrator-managed AI endpoint shown under Deployment. Individual
            provider keys are not accepted, and no personal key is stored for your account.
          </p>
        </div>
      </header>

      <div className="settings-ai-change">
        <h3>What enabling personal keys would change</h3>
        <ol className="settings-ai-list">
          <li>Each member could connect a provider key, stored encrypted for that account only.</li>
          <li>Questions and the passages retrieved for them would leave this deployment for the chosen provider.</li>
          <li>Role and folder filtering would still run here before any passage is sent.</li>
        </ol>
        <p className="settings-ai-requirement">An administrator must change the server environment and restart CyberShadow:</p>
        <pre className="code-block">
          <code>CYBERSHADOW_MODE=CLOUD{'\n'}CYBERSHADOW_USER_AI_KEYS_ENABLED=1</code>
        </pre>
        <p className="muted small">
          These are the values required to enable the feature, not the current configuration: Deployment reports Local
          mode. After the restart, an administrator can confirm the running values under <b>Admin → Overview →
          Deployment</b>.
        </p>
      </div>
    </section>
  );
}

function Deployment({ status, isAdmin }: { status: any; isAdmin: boolean }) {
  if (!status)
    return (
      <section className="panel">
        <p className="empty">Deployment status is unavailable.</p>
      </section>
    );

  const mode = status.mode === 'LOCAL' ? 'Local' : status.mode === 'ON_PREMISES' ? 'On-premises' : 'Cloud';
  const rows: [string, string][] = [
    ['Workspace', status.workspace_type === 'COMPANY' ? 'Company' : 'Personal'],
    ['Mode', mode],
    ['Cloud AI', status.external_ai_enabled ? 'Enabled' : 'Disabled'],
    ['Web search and reading', status.web_access_enabled ? 'Enabled' : 'Disabled'],
    ['Model', `${status.llm?.provider ?? 'Unknown'}${status.llm?.model ? ' · ' + status.llm.model : ''}`],
    [
      'Embeddings',
      `${status.embedding?.provider ?? 'Unknown'}${status.embedding?.model ? ' · ' + status.embedding.model : ''}`,
    ],
    ['Model endpoint', status.model_endpoint_host || 'Not reported'],
  ];
  const healthError = status.llm?.error || status.embedding?.error;

  return (
    <section className="panel">
      <header className="panel-head">
        <span className="panel-icon">
          <Icon name="Shield" size={18} />
        </span>
        <div>
          <h2>Deployment</h2>
          <p className="muted">Details about where answers are generated and what this deployment can reach.</p>
        </div>
      </header>
      <dl className="deployment-grid">
        {rows.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {healthError && (
        <p className="alert alert-warn" role="status">
          {healthError}
        </p>
      )}
      {isAdmin && status.desktop_company_setup_available && (
        <div className="settings-ai-change">
          <h3>Share a Company workspace</h3>
          <p className="muted">A Company workspace is hosted on one secure server so employees can use the same files and accounts from different computers. In the app menu, choose <b>Workspace → Connect to a Company server…</b> and enter the HTTPS address from your administrator.</p>
          <p className="muted small">This Personal workspace stays on this computer. Ask your Company administrator for the HTTPS server address and an employee account.</p>
        </div>
      )}
    </section>
  );
}

function AiSettings({ ai, reload }: { ai: any; reload: () => Promise<void> }) {
  const s = ai.setting;
  const [provider, setProvider] = useState<string>(s?.provider || 'openai');
  const [model, setModel] = useState<string>(s?.model || '');
  const [key, setKey] = useState('');
  const [active, setActive] = useState<boolean>(s?.active ?? true);
  const [ack, setAck] = useState<boolean>(!!s?.active);
  const [msg, setMsg] = useState('');
  const [msgError, setMsgError] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (s) {
      setProvider(s.provider);
      setModel(s.model);
      setActive(s.active);
      setAck(!!s.active);
    }
  }, [s?.provider, s?.model, s?.active]);

  const preset = ai.providers.find((p: any) => p.id === provider);

  const run = async (job: () => Promise<string>) => {
    setBusy(true);
    setMsg('');
    setMsgError(false);
    try {
      setMsg(await job());
    } catch (e: any) {
      setMsgError(true);
      setMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  const send = (method: string, path: string, body?: unknown) =>
    call(path, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });

  const save = () =>
    run(async () => {
      await send('PUT', '/api/v1/me/ai', {
        provider,
        model: model.trim() || preset?.example_model || '',
        api_key: key || null,
        active,
        acknowledged: ack,
      });
      setKey('');
      await reload();
      return 'Saved.';
    });

  const test = () =>
    run(async () => {
      const r = await send('POST', '/api/v1/me/ai/test');
      if (!r.ok) throw new Error(r.detail || 'The connection test failed.');
      return 'Connection works.';
    });

  const remove = () =>
    run(async () => {
      await send('DELETE', '/api/v1/me/ai');
      setKey('');
      setModel('');
      setAck(false);
      await reload();
      return 'Key removed. Answers use the AI endpoint configured for this deployment.';
    });

  return (
    <section className="panel">
      <header className="panel-head">
        <span className="panel-icon">
          <Icon name="Globe" size={18} />
        </span>
        <div>
          <h2>Personal AI provider</h2>
          <p className="muted">
            When switched on, your questions and the passages retrieved for them are sent to the provider you choose.
            Documents are still filtered by your permissions first, and search still runs locally.
          </p>
        </div>
      </header>

      {s && (
        <p className="saved-line">
          <span className={'dot ' + (s.active ? 'dot-warn' : 'dot-ok')} />
          Saved: {s.provider_label} · {s.model}
          {s.key_hint && ` · key ending ${s.key_hint}`} · {s.active ? 'in use' : 'switched off'}
        </p>
      )}

      <div className="form-grid">
        <div className="field">
          <label htmlFor="prov">Provider</label>
          <select id="prov" value={provider} onChange={(e) => setProvider(e.target.value)}>
            {ai.providers.map((p: any) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="mod">Model</label>
          <input id="mod" value={model} placeholder={preset?.example_model} onChange={(e) => setModel(e.target.value)} />
        </div>
        <div className="field field-full">
          <label htmlFor="key">API key</label>
          <input
            id="key"
            type="password"
            autoComplete="new-password"
            value={key}
            placeholder={s ? 'Leave blank to keep the saved key' : 'Paste your API key'}
            onChange={(e) => setKey(e.target.value)}
          />
        </div>
      </div>

      <div className="check-stack">
        <label className="check">
          <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
          <span>Use my key for my answers</span>
        </label>
        <label className="check check-warn">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
          <span>I understand my questions and the retrieved passages leave this machine and go to the provider.</span>
        </label>
      </div>

      <div className="form-actions">
        <button className="btn btn-primary" disabled={busy || (active && !ack) || (!s && !key)} onClick={save}>
          Save
        </button>
        <button className="btn btn-ghost" disabled={busy || !s} onClick={test}>
          Test connection
        </button>
        <button className="btn btn-danger" disabled={busy || !s} onClick={remove}>
          Remove key
        </button>
      </div>
      {msg && (
        <p className={msgError ? 'alert alert-error' : 'alert alert-info'} role={msgError ? 'alert' : 'status'}>
          {msg}
        </p>
      )}
    </section>
  );
}

export function SettingsView({ ai, status, reload, isAdmin, notificationsEnabled, onNotificationsChange }: Props) {
  const [section, setSection] = useState<Section>('account');
  const [notificationBusy, setNotificationBusy] = useState(false);
  const [notificationError, setNotificationError] = useState('');
  const visibleSections = SECTIONS.filter((item) => item.id !== 'notifications' || status?.workspace_type === 'COMPANY');

  return (
    <div className="page settings-page">
      <header className="page-head">
        <div className="page-head-text">
          <h2 className="page-title">Settings</h2>
          <p className="page-lede">Manage your account, AI access, connected clients, and deployment details.</p>
        </div>
      </header>

      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Settings sections">
          {visibleSections.map((s) => (
            <button
              key={s.id}
              className={'settings-nav-item' + (section === s.id ? ' is-active' : '')}
              aria-current={section === s.id ? 'page' : undefined}
              onClick={() => setSection(s.id)}
            >
              <Icon name={s.icon} size={16} />
              <span className="settings-nav-copy">
                <span>{s.label}</span>
                <small>{s.detail}</small>
              </span>
            </button>
          ))}
        </nav>

        <div className="settings-body" role="region" aria-label={`${visibleSections.find((item) => item.id === section)?.label ?? 'Settings'} settings`}>
          {section === 'account' && <PasswordSettings />}
          {section === 'ai' && (ai ? ai.enabled ? <AiSettings ai={ai} reload={reload} /> : <DisabledAi /> : <PanelLoading />)}
          {section === 'tokens' && <McpTokens />}
          {section === 'deployment' && <Deployment status={status} isAdmin={isAdmin} />}
          {section === 'notifications' && status?.workspace_type === 'COMPANY' && (
            <section className="panel">
              <header className="panel-head">
                <span className="panel-icon"><Icon name="Chat" size={18} /></span>
                <div><h2>Company chat notifications</h2><p className="muted">Show a Windows alert when a new chat message arrives while CyberShadow is minimized or unfocused.</p></div>
              </header>
              <label className="settings-notification-toggle">
                <input
                  type="checkbox"
                  checked={notificationsEnabled}
                  disabled={notificationBusy}
                  onChange={async (event) => {
                    const enabled = event.target.checked;
                    setNotificationBusy(true);
                    setNotificationError('');
                    try { await onNotificationsChange(enabled); }
                    catch (error: any) { setNotificationError(error?.message || 'Could not update notifications.'); }
                    finally { setNotificationBusy(false); }
                  }}
                />
                <span>Enable desktop notifications</span>
              </label>
              <p className="muted small">Alerts show the room and sender only. Message text is never shown. This setting applies to this computer and starts off.</p>
              {notificationError && <p className="alert alert-error" role="alert">{notificationError}</p>}
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
