// Change the signed-in account password through the authenticated API.
import { useState } from 'react';
import { call } from '../api';
import { Icon } from '../icons';

export function PasswordSettings() {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setNotice(''); setError('');
    if (newPassword !== confirmation) { setError('The new passwords do not match.'); return; }
    setBusy(true);
    try {
      await call('/api/v1/auth/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      });
      setCurrentPassword(''); setNewPassword(''); setConfirmation('');
      setNotice('Password changed. Other sign-ins and access tokens have been revoked. This device stays signed in.');
    } catch (err: any) { setError(err.message || 'Could not change the password.'); }
    finally { setBusy(false); }
  };

  return (
    <section className="panel">
      <header className="panel-head">
        <span className="panel-icon"><Icon name="Lock" size={18} /></span>
        <div><h2>Account password</h2><p className="muted">Change your sign-in password. Other signed-in devices and access tokens will be signed out.</p></div>
      </header>
      <form className="password-change-form" onSubmit={submit}>
        <div className="field"><label htmlFor="password-current">Current password</label><input id="password-current" type="password" autoComplete="current-password" required maxLength={256} value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} /></div>
        <div className="field"><label htmlFor="password-new">New password</label><input id="password-new" type="password" autoComplete="new-password" required minLength={12} maxLength={256} aria-describedby="password-hint" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} /><small className="muted" id="password-hint">Use at least 12 characters.</small></div>
        <div className="field"><label htmlFor="password-confirm">Confirm new password</label><input id="password-confirm" type="password" autoComplete="new-password" required minLength={12} maxLength={256} value={confirmation} onChange={(event) => setConfirmation(event.target.value)} /></div>
        <div className="form-actions form-actions-full"><button className="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Change password'}</button></div>
      </form>
      {error && <p className="alert alert-error" role="alert">{error}</p>}
      {notice && <p className="alert alert-info" role="status">{notice}</p>}
    </section>
  );
}
