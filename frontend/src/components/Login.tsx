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
  const [invitationCode, setInvitationCode] = useState('');
  const [invitationPassword, setInvitationPassword] = useState('');
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<{ id: string; name: string }[]>([]);
  const [setupAvailable, setSetupAvailable] = useState(false);
  const [workspaceType, setWorkspaceType] = useState<'PERSONAL' | 'COMPANY' | ''>('');
  const [creatingAccount, setCreatingAccount] = useState(false);
  const [redeemingInvitation, setRedeemingInvitation] = useState(false);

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

  const creatingAccountForm = creatingAccount;

  const workspaceLabel = workspaceType === 'PERSONAL'
    ? 'Personal · Offline workspace'
    : workspaceType === 'COMPANY'
      ? 'Company · Shared workspace'
      : 'Private knowledge manual';
  const companySetup = workspaceType === 'COMPANY' || API.startsWith('https://');
  const workspaceSummary = workspaceType === 'PERSONAL'
    ? 'Ask your local assistant about files in this workspace. Personal mode keeps AI requests on this machine.'
    : companySetup
      ? 'Your Company workspace is shared with your team. Your account only opens the files your role allows.'
      : 'Search the documents your role already permits. Every answer cites the passage it came from, so you can check the reasoning instead of guessing.';
  const privacySummary = workspaceType === 'PERSONAL'
    ? 'No third-party scripts or tracking. Personal mode uses its local AI service and the assistant has no web tools.'
    : 'No third-party scripts or tracking. Cloud AI stays off unless your deployment enables it, and the assistant has no web tools.';

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const endpoint = redeemingInvitation
        ? '/api/v1/auth/invitations/redeem'
        : creatingAccount
          ? '/api/v1/auth/setup'
          : '/api/v1/auth/login';
      const r = await fetch(API + endpoint, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(redeemingInvitation
          ? { code: invitationCode.trim(), password: invitationPassword }
          : { username, password, ...(creatingAccount && email.trim() ? { email: email.trim() } : {}) }),
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) {
        if (redeemingInvitation && r.status === 429) {
          setError('There have been too many invitation attempts. Wait a few minutes, then try again.');
          return;
        }
        if (redeemingInvitation) {
          throw Error('That invitation code is invalid or has expired. Check the code with your administrator and try again.');
        }
        if (companySetup && !creatingAccountForm && r.status === 401) {
          setError('That username or password did not match. Check the login details from your administrator and try again.');
          return;
        }
        if (companySetup && !creatingAccountForm && r.status === 429) {
          setError('There have been too many sign-in attempts. Wait a few minutes, then try again.');
          return;
        }
        throw Error(readableApiError(j.detail) || (creatingAccountForm ? 'Could not create the account. Check the details and try again.' : 'Sign in failed. Check your username and password.'));
      }
      onLogin(); // the session cookie is set by the response; no token enters JavaScript
    } catch (err: any) {
      setError(/failed to fetch|network ?error|load failed|fetch failed/i.test(err?.message || '')
        ? companySetup
          ? 'CyberShadow could not reach the Company server. Check your internet connection and try again. If it continues, ask your company administrator for help.'
          : 'CyberShadow could not reach its service. Check your connection or ask your administrator to check the Company server.'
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
            {companySetup && (
              <ol className="company-setup-progress" aria-label="Company setup progress">
                <li data-complete="true"><span>1</span><span>Connect</span></li>
                <li aria-current="step"><span>2</span><span>Sign in</span></li>
                <li><span>3</span><span>Ready</span></li>
              </ol>
            )}
            <h2>{redeemingInvitation ? 'Join your Company' : creatingAccount ? 'Create your account' : 'Sign in'}</h2>
            <p>
              {redeemingInvitation
                ? 'Enter the one-time invitation code from your administrator, then choose a password for your Company account.'
                : creatingAccount
                ? 'Set up the owner account for this Personal workspace.'
                : setupAvailable
                  ? 'Sign in to your workspace or create its first Personal account.'
                  : workspaceType === 'PERSONAL'
                    ? 'This Personal workspace already has an owner account. Sign in with that account’s username and password.'
                    : companySetup
                      ? 'Use the username and password your company administrator gave you. If you do not have them or forgot your password, ask your administrator for help.'
                      : 'Use your workspace account to open CyberShadow.'}
            </p>
          </div>

          <div className="login-fields">
            {redeemingInvitation ? <>
              <div className="field">
                <label htmlFor="invitation-code">Invitation code</label>
                <input id="invitation-code" autoComplete="one-time-code" value={invitationCode} onChange={(e) => setInvitationCode(e.target.value.trim())} minLength={43} maxLength={43} pattern="[A-Za-z0-9_\-]{43}" required />
              </div>
              <div className="field">
                <label htmlFor="invitation-password">Choose password</label>
                <input id="invitation-password" type="password" autoComplete="new-password" value={invitationPassword} onChange={(e) => setInvitationPassword(e.target.value)} minLength={12} maxLength={256} required />
                <small>Use at least 12 characters.</small>
              </div>
            </> : <>
              <div className="field">
                <label htmlFor="login-username">{creatingAccountForm ? 'Username' : 'Username or work email'}</label>
                <input
                  id="login-username"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  maxLength={creatingAccountForm ? 80 : 320}
                  pattern={creatingAccountForm ? '[A-Za-z0-9_.\\-]{3,80}' : undefined}
                  required
                />
                {creatingAccountForm && <small>Use 3–80 letters, numbers, periods, underscores, or hyphens.</small>}
              </div>
              <div className="field">
                <label htmlFor="login-password">{creatingAccountForm ? 'Create password' : 'Password'}</label>
                <input
                  id="login-password"
                  type="password"
                  autoComplete={creatingAccountForm ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  minLength={creatingAccountForm ? 12 : undefined}
                  maxLength={256}
                  required
                />
                {creatingAccountForm && <small>Use at least 12 characters.</small>}
              </div>
            </>}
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
              creatingAccountForm || redeemingInvitation ? 'Creating account…' : 'Signing in…'
            ) : (
              <>
                {redeemingInvitation ? 'Create account' : creatingAccount ? 'Create account' : 'Sign in'}
                <Icon name="Chevron" size={15} />
              </>
            )}
          </button>

          {setupAvailable && (
            <button type="button" className="btn btn-ghost btn-block" onClick={() => { setCreatingAccount((value) => !value); setError(''); }}>
              {creatingAccount ? 'Back to sign in' : 'Create your Personal account'}
            </button>
          )}

          {workspaceType === 'COMPANY' && (
            <button type="button" className="btn btn-ghost btn-block" onClick={() => { setRedeemingInvitation((value) => !value); setInvitationCode(''); setInvitationPassword(''); setError(''); }}>
              {redeemingInvitation ? 'Back to sign in' : 'I have a Company invitation code'}
            </button>
          )}

          {providers.length > 0 && (
            <p className="login-foot">External sign-in is not available in this desktop app yet. Use your CyberShadow username and password.</p>
          )}

          <p className="login-foot">
            <span className="dot dot-ok" />
            Session protected by a private app cookie
          </p>
        </form>
      </div>
    </main>
  );
}
