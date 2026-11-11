// Create and revoke scoped tokens for the local MCP integration.
import { useEffect, useState } from 'react';
import { call } from '../api';
import { Icon } from '../icons';

export function McpTokens() {
  const [tokens, setTokens] = useState<any[]>([]);
  const [label, setLabel] = useState('');
  const [fresh, setFresh] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);
  const [armed, setArmed] = useState<number | null>(null);

  const load = () =>
    call('/api/v1/auth/mcp-tokens')
      .then((r: any) => setTokens(r.tokens))
      .catch((e: any) => setMsg(e.message));

  useEffect(() => {
    load();
  }, []);

  const act = async (job: () => Promise<void>) => {
    setBusy(true);
    setMsg('');
    try {
      await job();
    } catch (e: any) {
      setMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  const copy = () => {
    if (navigator.clipboard)
      navigator.clipboard
        .writeText(fresh)
        .then(() => setMsg('Copied.'))
        .catch(() => setMsg('Copy failed; select the token manually.'));
    else setMsg('Clipboard unavailable; select the token manually.');
  };

  const create = (e: React.FormEvent) => {
    e.preventDefault();
    if (!label.trim()) return;
    act(async () => {
      const r: any = await call('/api/v1/auth/mcp-token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label }),
      });
      setFresh(r.access_token);
      setLabel('');
      load();
    });
  };

  return (
    <section className="panel">
      <header className="panel-head">
        <span className="panel-icon">
          <Icon name="Key" size={18} />
        </span>
        <div>
          <h2>MCP access tokens</h2>
          <p className="muted">
            Short-lived read-only tokens for the MCP server. They act as you, expire after an hour, and can be
            revoked here.
          </p>
        </div>
      </header>

      {fresh && (
        <div className="token-reveal">
          <p className="eyebrow-label">New token · shown once</p>
          <code>{fresh}</code>
          <div className="row">
            <button className="btn btn-ghost btn-sm" onClick={copy}>
              <Icon name="Copy" size={14} />
              Copy
            </button>
            <button className="btn btn-ghost btn-sm" onClick={() => setFresh('')}>
              Hide
            </button>
          </div>
        </div>
      )}

      <form className="inline-form" onSubmit={create}>
        <div className="field">
          <label htmlFor="mcplabel">Label</label>
          <input
            id="mcplabel"
            value={label}
            placeholder="e.g. Claude Desktop on my laptop"
            maxLength={80}
            onChange={(e) => setLabel(e.target.value)}
          />
        </div>
        <button className="btn btn-primary" disabled={busy || !label.trim()}>
          <Icon name="Plus" size={16} />
          Create token
        </button>
      </form>

      {tokens.length === 0 && <p className="empty">No active tokens. Create one when you connect an MCP client.</p>}

      {tokens.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Label</th>
                <th>Expires</th>
                <th>Status</th>
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {tokens.map((t: any) => (
                <tr key={t.id}>
                  <td>{t.label || '—'}</td>
                  <td className="mono muted">{new Date(t.expires_at).toLocaleString()}</td>
                  <td>
                    <span className={'tag' + (t.active ? ' tag-ok' : ' tag-muted')}>
                      {t.active ? 'Active' : 'Inactive'}
                    </span>
                  </td>
                  <td className="cell-end">
                    {t.active && (
                      <button
                        className={'btn btn-danger btn-sm' + (armed === t.id ? ' is-armed' : '')}
                        disabled={busy}
                        onClick={() =>
                          armed === t.id
                            ? act(async () => {
                                await call('/api/v1/auth/mcp-tokens/' + t.id, { method: 'DELETE' });
                                setArmed(null);
                                load();
                              })
                            : (setArmed(t.id), setTimeout(() => setArmed((c) => (c === t.id ? null : c)), 4000))
                        }
                      >
                        {armed === t.id ? 'Confirm revoke' : 'Revoke'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {msg && (
        <p className="alert alert-info" role="status">
          {msg}
        </p>
      )}
    </section>
  );
}
