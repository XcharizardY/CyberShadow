// Security data freshness and administrator connector health.
import { useEffect, useState } from 'react';
import { loadSecurityAdminStatus } from '../api';
import { Icon } from '../icons';
import type { SecurityAdminStatus, SecurityStatus as SecurityScope } from '../securityTypes';

type Props = {
  status: SecurityScope;
  isAdmin: boolean;
  onRefreshStatus: () => Promise<void> | void;
  onGoImport: () => void;
};

function when(value?: string | null) {
  if (!value) return '—';
  const date = new Date(value);
  return isNaN(date.getTime())
    ? '—'
    : date.toLocaleString([], {
        day: 'numeric',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
}

function Count({ label, value, warn = false }: { label: string; value: number | string; warn?: boolean }) {
  return (
    <div className="stat">
      <small className="eyebrow-label">{label}</small>
      <span className={'stat-num' + (warn ? ' is-warn' : '')}>{value}</span>
    </div>
  );
}

function FindingTags({ findings }: { findings: Record<string, number> }) {
  const rows = Object.entries(findings || {}).filter(([, count]) => count > 0);
  if (rows.length === 0) return <p className="muted small">No findings are in this scope.</p>;
  return (
    <p className="security-status-tags">
      {rows.map(([name, count]) => (
        <span className="tag tag-muted" key={name}>
          {name.replace(/_/g, ' ')} {count}
        </span>
      ))}
    </p>
  );
}

function AdminRunTable({ admin }: { admin: SecurityAdminStatus }) {
  const names = new Map(admin.connectors.map((connector) => [connector.id, connector.name]));
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th>Run</th>
            <th>Connector</th>
            <th>Started</th>
            <th>Status</th>
            <th>Records</th>
            <th>Error</th>
          </tr>
        </thead>
        <tbody>
          {admin.recent_runs.length === 0 && (
            <tr>
              <td colSpan={6} className="muted">
                No import runs yet.
              </td>
            </tr>
          )}
          {admin.recent_runs.map((run) => (
            <tr key={run.id}>
              <td className="mono">#{run.id}</td>
              <td>{names.get(run.connector_id) || `connector ${run.connector_id}`}</td>
              <td>{when(run.started_at)}</td>
              <td>
                <span className={'tag ' + (run.status === 'completed' ? 'tag-ok' : run.status === 'failed' ? 'tag-bad' : 'tag-warn')}>
                  {run.status}
                </span>{' '}
                {run.dry_run && <span className="tag tag-muted">dry run</span>}
              </td>
              <td className="mono">
                {run.records_seen} seen · {run.records_created} new · {run.records_updated} updated · {run.records_failed} failed
              </td>
              <td className="cell-wrap">{run.status === 'failed' ? 'Run failed; open Import for the bounded error.' : '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Caller-visible freshness for everyone; administrators also see global connector and run health. */
export function SecurityStatus({ status, isAdmin, onRefreshStatus, onGoImport }: Props) {
  const [admin, setAdmin] = useState<SecurityAdminStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const loadAdmin = async () => {
    if (!isAdmin) return;
    setLoading(true);
    try {
      setAdmin(await loadSecurityAdminStatus());
      setError('');
    } catch (caught: any) {
      setError(caught?.message || 'Administrator security status could not be loaded.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isAdmin) void loadAdmin();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin]);

  const refresh = async () => {
    setRefreshing(true);
    setError('');
    try {
      await onRefreshStatus();
      await loadAdmin();
    } catch (caught: any) {
      setError(caught?.message || 'The security scope could not be refreshed.');
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="security-status-page">
      <header className="security-page-head">
        <div>
          <h2>What the assistant can see</h2>
          <p>
            Readable counts come from the same scope checks as retrieval. Administrators also see imported totals, connector
            health and recent runs; those global totals are not shown to other roles.
          </p>
        </div>
        <div className="security-page-actions">
          {isAdmin && (
            <button type="button" className="btn btn-ghost" onClick={onGoImport}>
              <Icon name="Upload" size={15} /> Import data
            </button>
          )}
          <button type="button" className="btn btn-ghost" onClick={refresh} disabled={refreshing}>
            <Icon name="Refresh" size={15} /> {refreshing ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </header>

      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}

      <section className="panel" aria-labelledby="security-readable-status">
        <div className="panel-head">
          <span className="panel-icon" aria-hidden="true">
            <Icon name="Shield" size={18} />
          </span>
          <div>
            <h2 id="security-readable-status">Your readable scope</h2>
            <p>Counts cover only assets, findings and security documents your account can read.</p>
          </div>
        </div>
        <div className="stat-grid">
          <Count label="Readable assets" value={status.assets} />
          <Count label="Security documents" value={status.documents} />
          <Count label="Findings" value={status.findings_total} />
          <Count label="Stale active" value={status.stale_active_findings} warn={status.stale_active_findings > 0} />
        </div>
        <FindingTags findings={status.findings} />
        <dl className="security-status-list">
          <div>
            <dt>Last import anywhere</dt>
            <dd>{when(status.latest_import_at)}</dd>
          </div>
          <div>
            <dt>Stale after</dt>
            <dd>{status.freshness_days} days</dd>
          </div>
          <div>
            <dt>Stale cutoff</dt>
            <dd>{when(status.stale_cutoff)}</dd>
          </div>
          <div>
            <dt>Checked</dt>
            <dd>{when(status.checked_at)}</dd>
          </div>
        </dl>
      </section>

      {isAdmin && (
        <>
          <section className="panel" aria-labelledby="security-global-status">
            <div className="panel-head">
              <span className="panel-icon" aria-hidden="true">
                <Icon name="Shield" size={18} />
              </span>
              <div>
                <h2 id="security-global-status">Global imported data</h2>
                <p>Administrator-only totals across every imported security record.</p>
              </div>
            </div>
            {loading && !admin ? (
              <p className="muted small">
                <span className="spinner" aria-hidden="true" /> Loading administrator status…
              </p>
            ) : admin ? (
              <>
                <div className="stat-grid">
                  <Count label="Assets" value={admin.assets} />
                  <Count label="Findings" value={admin.findings_total} />
                  <Count label="Vulnerabilities" value={admin.vulnerabilities} />
                  <Count label="Advisories" value={admin.advisories} />
                  <Count label="Patches" value={admin.patches} />
                </div>
                <FindingTags findings={admin.findings} />
                <p className="rail-note">
                  Latest import {when(admin.latest_import_at)}. Freshness window {admin.freshness_days} days. Checked{' '}
                  {when(admin.checked_at)}.
                </p>
              </>
            ) : (
              <p className="muted small">Administrator status is unavailable.</p>
            )}
          </section>

          <section className="panel" aria-labelledby="security-connectors">
            <div className="panel-head">
              <span className="panel-icon" aria-hidden="true">
                <Icon name="Upload" size={18} />
              </span>
              <div>
                <h2 id="security-connectors">Connectors</h2>
                <p>File connectors are upload-driven and cannot be scheduled by accident.</p>
              </div>
            </div>
            {admin ? (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Connector</th>
                      <th>Kind</th>
                      <th>Status</th>
                      <th>Last run</th>
                      <th>Last success</th>
                    </tr>
                  </thead>
                  <tbody>
                    {admin.connectors.length === 0 && (
                      <tr>
                        <td colSpan={5} className="muted">
                          No connectors yet. The first upload creates one.
                        </td>
                      </tr>
                    )}
                    {admin.connectors.map((connector) => (
                      <tr key={connector.id}>
                        <td>{connector.name}</td>
                        <td className="mono">{connector.kind}</td>
                        <td>
                          <span className="tag tag-muted">{connector.status}</span>{' '}
                          <span className="tag tag-muted">{connector.enabled ? 'enabled' : 'manual'}</span>
                        </td>
                        <td>{when(connector.last_run_at)}</td>
                        <td>{when(connector.last_success_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted small">Connector health is administrator-only.</p>
            )}
          </section>

          <section className="panel" aria-labelledby="security-recent-runs">
            <div className="panel-head">
              <span className="panel-icon" aria-hidden="true">
                <Icon name="Refresh" size={18} />
              </span>
              <div>
                <h2 id="security-recent-runs">Recent import runs</h2>
                <p>The ten newest runs. Open Import for the full run history and bounded errors.</p>
              </div>
            </div>
            {admin ? <AdminRunTable admin={admin} /> : <p className="muted small">No administrator status loaded.</p>}
          </section>
        </>
      )}

      {!isAdmin && (
        <p className="rail-note">
          Import controls and global connector health are available to administrators only.
        </p>
      )}
    </div>
  );
}
