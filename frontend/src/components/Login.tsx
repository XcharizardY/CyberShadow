// Sign-in and first-run Personal account setup using the server session cookie.
// Handles first-run Personal setup, password sign-in, and configured Company identity providers.
import { useEffect, useState } from 'react';
import { API } from '../api';
import { Icon } from '../icons';
import { BrandMark } from './BrandMark';

function readableApiError(detail: unknown): string | null {
  if (typeof detail === 'string' && detail.trim()) return detail;
  if (!Array.isArray(detail)) return null;

  const messages = detail.map((item) => {
    if (!item || typeof item !== 'object') return typeof item === 'string' ? item : '';
    const issue = item as { loc?: unknown; msg?: unknown; type?: unknown };
    const location = Array.isArray(issue.loc) ? issue.loc.filter((part): part is string => typeof part === 'string') : [];
    const field = location[location.length - 1];
    const fieldName = field === 'username' ? 'Username' : field === 'password' ? 'Password' : field === 'email' ? 'Email' : '';
    if (field === 'username' && issue.type === 'string_pattern_mismatch') {
      return 'Username: use 3–80 letters, numbers, periods, underscores, or hyphens.';
    }
    if (field === 'password' && issue.type === 'string_too_short') {
      return 'Password: use at least 12 characters.';
    }
    const message = typeof issue.msg === 'string' ? issue.msg.replace(/^Value error,\s*/i, '') : '';
    return [fieldName, message].filter(Boolean).join(': ');
  }).filter(Boolean);

  return messages.length ? messages.join(' ') : null;
}

export function Login({ onLogin }: { onLogin: () => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<{ id: string; name: string }[]>([]);
  const [setupAvailable, setSetupAvailable] = useState(false);
  const [workspaceType, setWorkspaceType] = useState<'PERSONAL' | 'COMPANY' | ''>('');
  const [creatingAccount, setCreatingAccount] = useState(false);

  useEffect(() => {
    fetch(API + '/api/v1/auth/providers', { credentials: 'include' })
      .then((r) => r.ok ? r.json() : { providers: [] })
      .then((data) => {
        setProviders(Array.isArray(data.providers) ? data.providers : []);
        setSetupAvailable(data.account_setup_available === true);
        setWorkspaceType(data.workspace_type === 'PERSONAL' || data.workspace_type === 'COMPANY' ? data.workspace_type : '');
      })
      .catch(() => { setProviders([]); setSetupAvailable(false); setWorkspaceType(''); });
  }, []);

  const workspaceLabel = workspaceType === 'PERSONAL'
    ? 'Personal · Offline workspace'
    : workspaceType === 'COMPANY'
      ? 'Company · Shared workspace'
      : 'Private knowledge manual';
  const workspaceSummary = workspaceType === 'PERSONAL'
    ? 'Ask your local assistant about files in this workspace. Personal mode has no web tools and keeps AI requests on this machine.'
    : workspaceType === 'COMPANY'
      ? 'Search shared company files within your role. Public web search and page reading depend on company settings.'
      : 'Search the documents your role already permits. Every answer cites the passage it came from, so you can check the reasoning instead of guessing.';
  const privacySummary = workspaceType === 'PERSONAL'
    ? 'No third-party scripts or tracking. Personal mode uses its local AI service and keeps web access off.'
    : 'No third-party scripts or tracking. Cloud AI and web access stay off unless your deployment enables them.';

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const r = await fetch(API + (creatingAccount ? '/api/v1/auth/setup' : '/api/v1/auth/login'), {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, ...(creatingAccount && email.trim() ? { email: email.trim() } : {}) }),
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw Error(readableApiError(j.detail) || (creatingAccount ? 'Could not create the account. Check the details and try again.' : 'Sign in failed. Check your username and password.'));
      onLogin(); // the session cookie is set by the response; no token enters JavaScript
    } catch (err: any) {
      setError(/failed to fetch|network ?error|load failed|fetch failed/i.test(err?.message || '')
        ? 'CyberShadow could not reach its local service. Restart the app or check that the server is running, then try again.'
        : err?.message || 'Sign in failed. Check your username and password.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="login-page">
      <div className="login-shell">
        <section className="login-story" aria-label="About CyberShadow">
          <div className="login-story-brand">
            <span className="login-story-mark">
              <BrandMark size={48} />
            </span>
            <span className="login-story-word">
              <b>CyberShadow</b>
              <small>{workspaceLabel}</small>
            </span>
          </div>

          <div className="login-story-copy">
            <h1>
              Answers you can trust.
              <em>Sources you can open.</em>
            </h1>
            <p>{workspaceSummary}</p>
          </div>

          <ol className="login-promises">
            <li>
              <div>
                <strong>Scoped to your role</strong>
                <small>Only the folders and records you are cleared to read.</small>
              </div>
            </li>
            <li>
              <div>
                <strong>Evidence in every answer</strong>
                <small>Open the cited passage without losing your place.</small>
              </div>
            </li>
            <li>
              <div>
                <strong>Private by default</strong>
              <small>{privacySummary}</small>
              </div>
            </li>
          </ol>
        </section>

        <form className="login-card" onSubmit={submit}>
          <div className="login-intro">
            <h2>{creatingAccount ? 'Create your account' : 'Sign in'}</h2>
            <p>
              {creatingAccount
                ? 'Set up the owner account for this Personal workspace.'
                : setupAvailable
                  ? 'Sign in to your workspace or create its first Personal account.'
                  : workspaceType === 'PERSONAL'
                    ? 'This Personal workspace already has an owner account. Sign in with that account’s username and password.'
                    : workspaceType === 'COMPANY'
                      ? 'Use your company account. If you do not have one, ask your company administrator to create it.'
                      : 'Use your workspace account to open CyberShadow.'}
            </p>
          </div>

          <div className="login-fields">
            <div className="field">
              <label htmlFor="login-username">{creatingAccount ? 'Username' : 'Username or work email'}</label>
              <input
                id="login-username"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                maxLength={creatingAccount ? 80 : 320}
                pattern={creatingAccount ? '[A-Za-z0-9_.-]{3,80}' : undefined}
                required
              />
              {creatingAccount && <small>Use 3–80 letters, numbers, periods, underscores, or hyphens.</small>}
            </div>
            <div className="field">
              <label htmlFor="login-password">{creatingAccount ? 'Create password' : 'Password'}</label>
              <input
                id="login-password"
                type="password"
                autoComplete={creatingAccount ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                minLength={creatingAccount ? 12 : undefined}
                maxLength={256}
                required
              />
              {creatingAccount && <small>Use at least 12 characters.</small>}
            </div>
          </div>
          {creatingAccount && (
            <div className="field">
              <label htmlFor="setup-email">Email (optional)</label>
              <input id="setup-email" type="email" autoComplete="email" maxLength={320} value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
          )}

          {error && (
            <p className="alert alert-error" role="alert">
              {error}
            </p>
          )}

          <button className="btn btn-primary btn-block" disabled={busy}>
            {busy ? (
              creatingAccount ? 'Creating account…' : 'Signing in…'
            ) : (
              <>
                {creatingAccount ? 'Create account' : 'Sign in'}
                <Icon name="Chevron" size={15} />
              </>
            )}
          </button>

          {setupAvailable && (
            <button type="button" className="btn btn-ghost btn-block" onClick={() => { setCreatingAccount((value) => !value); setError(''); }}>
              {creatingAccount ? 'Back to sign in' : 'Create your Personal account'}
            </button>
          )}

          {providers.length > 0 && (
            <div className="login-provider-list" aria-label="Other sign-in options">
              <p className="login-provider-divider"><span>or continue with</span></p>
              {providers.map((provider) => (
                <a className="btn btn-ghost btn-block" key={provider.id} href={`${API}/api/v1/auth/oidc/${provider.id}/start`}>
                  {provider.name}
                </a>
              ))}
            </div>
          )}

          <p className="login-foot">
            <span className="dot dot-ok" />
            Session protected by a private browser cookie
          </p>
        </form>
      </div>
    </main>
  );
}
