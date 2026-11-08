// Administrator firewall log upload, preview, and import history.
import { useEffect, useRef, useState } from 'react';
import { firewallImportRuns, importFirewallLog } from '../api';
import { Icon } from '../icons';
import type { FirewallImportResult, FirewallImportRun } from '../firewallTypes';
import { importStatusTone, sizeLabel, when } from '../firewallFormat';

type Props = {
  onImported: () => void;
};

function ResultCounts({ result }: { result: FirewallImportResult }) {
  const rows: [string, number][] = [
    ['Parsed', result.events_parsed],
    ['Inserted', result.events_inserted],
    ['Duplicate', result.events_duplicate],
    ['Alerts generated', result.alerts_generated],
    ['Alerts inserted', result.alerts_inserted],
    ['Skipped', result.skipped],
  ];
  return (
    <div className="security-counts">
      {rows.map(([label, value]) => (
        <div className="security-count" key={label}>
          <b>{value.toLocaleString()}</b>
          <span>{label}</span>
        </div>
      ))}
    </div>
  );
}

function RunTable({ runs }: { runs: FirewallImportRun[] }) {
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th>Run</th>
            <th>File</th>
            <th>Actor</th>
            <th>Started</th>
            <th>Status</th>
            <th>Events</th>
            <th>Alerts</th>
            <th>Error</th>
          </tr>
        </thead>
        <tbody>
          {runs.length === 0 && (
            <tr>
              <td colSpan={8} className="muted">
                No firewall imports yet.
              </td>
            </tr>
          )}
          {runs.map((run) => (
            <tr key={run.run_id}>
              <td className="mono">#{run.run_id}</td>
              <td className="cell-wrap">{run.file_name}</td>
              <td>{run.actor || '—'}</td>
              <td className="mono">{when(run.started_at)}</td>
              <td>
                <span className={'tag ' + importStatusTone(run.status)}>{run.status}</span>{' '}
                {run.dry_run && <span className="tag tag-muted">dry run</span>}
              </td>
              <td className="mono">
                {run.events_parsed} parsed · {run.events_inserted} new · {run.events_duplicate} duplicate · {run.skipped}{' '}
                skipped
              </td>
              <td className="mono">
                {run.alerts_generated} generated · {run.alerts_inserted} new
              </td>
              <td className="cell-wrap" title={run.error || undefined}>
                {run.error || '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Administrator-only firewall log upload, dry-run preview and import history. */
export function FirewallImport({ onImported }: Props) {
  const [file, setFile] = useState<File | null>(null);
  const [dryRun, setDryRun] = useState(true);
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<FirewallImportResult | null>(null);
  const [error, setError] = useState('');
  const [refreshNote, setRefreshNote] = useState('');
  const [runs, setRuns] = useState<FirewallImportRun[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [nextOffset, setNextOffset] = useState<number | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState('');
  const fileInput = useRef<HTMLInputElement>(null);

  const loadHistory = async (reset: boolean) => {
    setHistoryLoading(true);
    try {
      const page = await firewallImportRuns(25, reset ? 0 : nextOffset ?? 0);
      setRuns((current) => (reset ? page.runs : [...current, ...page.runs]));
      setHasMore(page.has_more);
      setNextOffset(page.next_offset);
      setHistoryError('');
    } catch (caught: any) {
      setHistoryError(caught?.message || 'Firewall import history could not be loaded.');
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    void loadHistory(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const pickFile = (next: File | null) => {
    setFile(next);
    setResult(null);
    setError('');
    setRefreshNote('');
  };

  const drop = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    const next = event.dataTransfer.files?.[0];
    if (next) pickFile(next);
  };

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!file) {
      setError('Choose a firewall log first.');
      return;
    }
    const body = new FormData();
    body.append('file', file);
    body.append('dry_run', String(dryRun));

    setSubmitting(true);
    setError('');
    setRefreshNote('');
    setResult(null);
    try {
      const payload = await importFirewallLog(body);
      setResult(payload);
      await loadHistory(true);
      if (!payload.dry_run && (payload.status === 'completed' || payload.status === 'partial')) {
        try {
          onImported();
        } catch {
          setRefreshNote('The import finished, but the overview could not be refreshed. Use Refresh on Overview.');
        }
      }
    } catch (caught: any) {
      setError(
        caught?.status === 413
          ? 'The file exceeds the configured upload limit. Split the log and try again.'
          : caught?.message || 'The firewall import could not be completed.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="firewall-page">
      <header className="firewall-page-head">
        <div>
          <h2>Load firewall telemetry</h2>
          <p>
            Uploads are parsed and normalized on the server. A dry run reports the same counts and bounded errors without
            keeping any event or alert rows; the import-run record is retained either way.
          </p>
        </div>
      </header>

      <div className="security-import-layout">
        <section className="panel" aria-labelledby="firewall-import-title">
          <div className="panel-head">
            <span className="panel-icon" aria-hidden="true">
              <Icon name="Upload" size={18} />
            </span>
            <div>
              <h2 id="firewall-import-title">New import</h2>
              <p>Only administrators can import firewall logs; the rest of the workspace is read-only.</p>
            </div>
          </div>

          <form className="security-import-form" onSubmit={submit}>
            <div
              className={'upload-drop security-import-drop' + (dragging ? ' is-over' : '')}
              onDragOver={(event) => {
                event.preventDefault();
                setDragging(true);
              }}
              onDragLeave={(event) => {
                if (!event.currentTarget.contains(event.relatedTarget as Node)) setDragging(false);
              }}
              onDrop={drop}
            >
              <span className="upload-icon" aria-hidden="true">
                <Icon name="Upload" size={18} />
              </span>
              <div className="upload-copy">
                <b>{file ? file.name : 'Drop a firewall log here'}</b>
                <small>{file ? sizeLabel(file.size) : 'CSV-style text log, one record per line'}</small>
              </div>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => fileInput.current?.click()}
                disabled={submitting}
              >
                Choose file
              </button>
              <input
                ref={fileInput}
                className="sr-only"
                type="file"
                accept=".log,.txt,.csv,text/plain"
                onChange={(event) => {
                  const next = event.target.files?.[0] ?? null;
                  event.target.value = '';
                  pickFile(next);
                }}
                aria-label="Choose a firewall log"
              />
            </div>

            <div className="check-stack">
              <label className="check">
                <input type="checkbox" checked={dryRun} onChange={(event) => setDryRun(event.target.checked)} />
                <span>
                  <b>Dry run</b>
                  <small className="muted">Report counts and errors, then roll back all event and alert writes.</small>
                </span>
              </label>
            </div>

            <details className="security-import-advanced">
              <summary>Expected log format</summary>
              <div className="field">
                <p className="mono small">timestamp,direction,action,protocol,src_ip,src_port,dst_ip,dst_port</p>
                <small className="muted">
                  Blank lines and lines starting with # are ignored. Malformed records are skipped and reported by line
                  number and reason; their values are never echoed.
                </small>
              </div>
            </details>

            {error && (
              <p className="alert alert-error" role="alert">
                {error}
              </p>
            )}

            <div className="form-actions">
              <button className="btn btn-primary" disabled={submitting || !file}>
                {submitting ? 'Importing…' : dryRun ? 'Preview import' : 'Import log'}
                {!submitting && <Icon name="Upload" size={15} />}
              </button>
              <span className="muted small">
                {dryRun ? 'No event or alert rows will be kept.' : 'This writes firewall events and alerts.'}
              </span>
            </div>
          </form>
        </section>

        <section
          className="panel security-import-result"
          aria-labelledby="firewall-import-result-title"
          aria-live="polite"
        >
          <div className="panel-head">
            <span className="panel-icon" aria-hidden="true">
              <Icon name="Check" size={18} />
            </span>
            <div>
              <h2 id="firewall-import-result-title">Import result</h2>
              <p>The latest run stays visible here; older runs are in the history below.</p>
            </div>
          </div>
          {!result ? (
            <p className="muted small">Run a preview or import to see parsed, inserted, duplicate and alert counts.</p>
          ) : (
            <>
              <div className="security-import-result-head">
                <div>
                  <p className="eyebrow-label">{result.file_name}</p>
                  <h3>{result.dry_run ? 'Dry-run preview' : 'Import completed'}</h3>
                </div>
                <div className="security-import-badges">
                  <span className={'tag ' + importStatusTone(result.status)}>{result.status}</span>
                  {result.dry_run && <span className="tag tag-muted">dry run</span>}
                </div>
              </div>
              <ResultCounts result={result} />
              {refreshNote && <p className="alert alert-warn">{refreshNote}</p>}
              {result.error && <p className="alert alert-warn">{result.error}</p>}
              {result.errors.length > 0 && (
                <ul className="security-import-errors">
                  {result.errors.map((message, index) => (
                    <li key={`${index}-${message}`}>{message}</li>
                  ))}
                </ul>
              )}
              <p className="rail-note">
                {result.dry_run
                  ? 'Preview only. Counts predict the import, but every event and alert write was rolled back.'
                  : result.status === 'failed'
                    ? 'The failed run is recorded in history. Fix the file and try again.'
                    : 'The import is recorded in history and the overview will refresh on its next load.'}
              </p>
            </>
          )}
        </section>
      </div>

      <section className="panel" aria-labelledby="firewall-import-history-title">
        <div className="security-page-head security-import-history-head">
          <div>
            <h2 id="firewall-import-history-title">Imports</h2>
            <p>Newest first. Errors are bounded and never include log lines, addresses or file contents.</p>
          </div>
          <div className="security-page-actions">
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => void loadHistory(true)}
              disabled={historyLoading}
            >
              <Icon name="Refresh" size={15} /> {historyLoading ? 'Loading…' : 'Refresh'}
            </button>
          </div>
        </div>
        {historyError && (
          <p className="alert alert-error" role="alert">
            {historyError}
          </p>
        )}
        <RunTable runs={runs} />
        {hasMore && (
          <div className="form-actions">
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => void loadHistory(false)}
              disabled={historyLoading}
            >
              {historyLoading ? 'Loading…' : 'Load older runs'}
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
