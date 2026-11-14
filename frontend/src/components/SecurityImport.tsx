// Administrator upload and history for security scanner and CVE data.
import { useEffect, useRef, useState } from 'react';
import { importSecurity, securityImportRuns } from '../api';
import { Icon } from '../icons';
import type { SecurityImportResult, SecurityImportRun } from '../securityTypes';

type Props = {
  onImported: () => Promise<void> | void;
  onGoStatus: () => void;
};

type ImportKind = 'scanner' | 'cve';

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

function sizeLabel(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.ceil(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function statusTone(status: string) {
  if (status === 'completed') return 'tag-ok';
  if (status === 'partial') return 'tag-warn';
  return 'tag-bad';
}

function ResultCounts({ result }: { result: SecurityImportResult }) {
  const rows: [string, number][] = [
    ['Seen', result.records_seen],
    ['Created', result.records_created],
    ['Updated', result.records_updated],
    ['Skipped', result.records_skipped],
    ['Failed', result.records_failed],
    ['Closed', result.findings_closed],
  ];
  return (
    <div className="security-counts">
      {rows.map(([label, value]) => (
        <div className="security-count" key={label}>
          <b>{value}</b>
          <span>{label}</span>
        </div>
      ))}
    </div>
  );
}

function RunTable({ runs }: { runs: SecurityImportRun[] }) {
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
          {runs.length === 0 && (
            <tr>
              <td colSpan={6} className="muted">
                No import runs yet.
              </td>
            </tr>
          )}
          {runs.map((run) => (
            <tr key={run.run_id}>
              <td className="mono">#{run.run_id}</td>
              <td>{run.connector_name}</td>
              <td>{when(run.started_at)}</td>
              <td>
                <span className={'tag ' + statusTone(run.status)}>{run.status}</span>{' '}
                {run.dry_run && <span className="tag tag-muted">dry run</span>}
                {run.complete_snapshot && <span className="tag tag-muted">complete</span>}
              </td>
              <td className="mono">
                {run.records_seen} seen · {run.records_created} new · {run.records_updated} updated · {run.records_failed} failed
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

/** Administrator-only upload and run-history screen for scanner and CVE snapshots. */
export function SecurityImport({ onImported, onGoStatus }: Props) {
  const [kind, setKind] = useState<ImportKind>('scanner');
  const [connectorName, setConnectorName] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [dryRun, setDryRun] = useState(true);
  const [completeSnapshot, setCompleteSnapshot] = useState(false);
  const [mappingJson, setMappingJson] = useState('');
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<SecurityImportResult | null>(null);
  const [error, setError] = useState('');
  const [refreshNote, setRefreshNote] = useState('');
  const [runs, setRuns] = useState<SecurityImportRun[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState('');
  const fileInput = useRef<HTMLInputElement>(null);

  const loadHistory = async (append = false) => {
    setHistoryLoading(true);
    try {
      const page = await securityImportRuns(25, append ? runs.length : 0);
      setRuns((current) => (append ? [...current, ...page.runs] : page.runs));
      setHasMore(page.has_more);
      setHistoryError('');
    } catch (caught: any) {
      setHistoryError(caught?.message || 'Import history could not be loaded.');
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    void loadHistory(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const chooseKind = (next: ImportKind) => {
    setKind(next);
    setFile(null);
    setMappingJson('');
    setResult(null);
    setError('');
    setRefreshNote('');
  };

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
      setError('Choose a scanner export or CVE snapshot first.');
      return;
    }
    if (!connectorName.trim()) {
      setError('Name the connector that will own this import.');
      return;
    }
    const body = new FormData();
    body.append('file', file);
    body.append('connector_name', connectorName.trim());
    body.append('complete_snapshot', String(completeSnapshot));
    body.append('dry_run', String(dryRun));
    if (kind === 'scanner' && mappingJson.trim()) body.append('mapping_json', mappingJson.trim());

    setSubmitting(true);
    setError('');
    setRefreshNote('');
    setResult(null);
    try {
      const payload = await importSecurity(kind, body);
      setResult(payload);
      await loadHistory(false);
      if (!payload.dry_run && (payload.status === 'completed' || payload.status === 'partial')) {
        try {
          await onImported();
        } catch {
          setRefreshNote('The import finished, but the readable status could not be refreshed. Use Refresh on the Status screen.');
        }
      }
    } catch (caught: any) {
      setError(
        caught?.status === 413
          ? 'The file exceeds the configured upload limit. Reduce the export and try again.'
          : caught?.message || 'The import could not be completed.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="security-import-page">
      <header className="security-page-head">
        <div>
          <h2>Load scanner and CVE data</h2>
          <p>
            Uploads are parsed and normalized on the server. Dry runs report the same counts and errors without keeping any
            domain rows. A complete snapshot may close open findings that are absent from the file.
          </p>
        </div>
        <div className="security-page-actions">
          <button type="button" className="btn btn-ghost" onClick={onGoStatus}>
            <Icon name="Shield" size={15} /> View status
          </button>
        </div>
      </header>

      <div className="security-import-layout">
        <section className="panel" aria-labelledby="security-import-title">
          <div className="panel-head">
            <span className="panel-icon" aria-hidden="true">
              <Icon name="Upload" size={18} />
            </span>
            <div>
              <h2 id="security-import-title">New import</h2>
              <p>Only administrators can import. The assistant itself remains read-only.</p>
            </div>
          </div>

          <form className="security-import-form" onSubmit={submit}>
            <div className="segmented" role="group" aria-label="Import type">
              <button type="button" aria-pressed={kind === 'scanner'} onClick={() => chooseKind('scanner')}>
                Scanner export
              </button>
              <button type="button" aria-pressed={kind === 'cve'} onClick={() => chooseKind('cve')}>
                CVE snapshot
              </button>
            </div>

            <div className="field">
              <label htmlFor="security-import-connector">Connector name</label>
              <input
                id="security-import-connector"
                value={connectorName}
                onChange={(event) => setConnectorName(event.target.value)}
                maxLength={160}
                required
                autoComplete="off"
                placeholder={kind === 'scanner' ? 'e.g. nessus-weekly' : 'e.g. cve-feed'}
              />
              <small className="muted">
                The connector records provenance and run history. Keep one name per format; a file connector is never
                scheduled automatically.
              </small>
            </div>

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
                <b>{file ? file.name : 'Drop an export here'}</b>
                <small>
                  {file
                    ? sizeLabel(file.size)
                    : kind === 'scanner'
                      ? 'CSV or JSON scanner export'
                      : 'JSON CVE/advisory snapshot'}
                </small>
              </div>
              <button type="button" className="btn btn-ghost" onClick={() => fileInput.current?.click()} disabled={submitting}>
                Choose file
              </button>
              <input
                ref={fileInput}
                className="sr-only"
                type="file"
                accept={kind === 'scanner' ? '.csv,.json' : '.json'}
                onChange={(event) => {
                  const next = event.target.files?.[0] ?? null;
                  event.target.value = '';
                  pickFile(next);
                }}
                aria-label={kind === 'scanner' ? 'Choose a scanner export' : 'Choose a CVE snapshot'}
              />
            </div>

            <div className="check-stack">
              <label className="check">
                <input type="checkbox" checked={dryRun} onChange={(event) => setDryRun(event.target.checked)} />
                <span>
                  <b>Dry run</b>
                  <small className="muted">Report counts and errors, then roll back all domain writes.</small>
                </span>
              </label>
              <label className="check">
                <input
                  type="checkbox"
                  checked={completeSnapshot}
                  onChange={(event) => setCompleteSnapshot(event.target.checked)}
                />
                <span>
                  <b>Complete snapshot</b>
                  <small className="muted">
                    Records the file as the full source snapshot. For scanner imports, findings absent from a clean snapshot
                    may be closed.
                  </small>
                </span>
              </label>
            </div>

            {kind === 'scanner' && (
              <details className="security-import-advanced">
                <summary>Column mapping (optional)</summary>
                <div className="field">
                  <label htmlFor="security-import-mapping">JSON mapping</label>
                  <textarea
                    id="security-import-mapping"
                    value={mappingJson}
                    onChange={(event) => setMappingJson(event.target.value)}
                    rows={3}
                    placeholder='{"finding_id": "Finding ID", "severity": "Risk"}'
                    spellCheck={false}
                  />
                  <small className="muted">
                    Map canonical fields to source columns. Columns already named like canonical fields need no mapping.
                  </small>
                </div>
              </details>
            )}

            {error && (
              <p className="alert alert-error" role="alert">
                {error}
              </p>
            )}

            <div className="form-actions">
              <button className="btn btn-primary" disabled={submitting || !file || !connectorName.trim()}>
                {submitting ? 'Importing…' : dryRun ? 'Preview import' : 'Import data'}
                {!submitting && <Icon name="Upload" size={15} />}
              </button>
              <span className="muted small">
                {dryRun ? 'No domain rows will be kept.' : 'This writes to the security tables.'}
              </span>
            </div>
          </form>
        </section>

        <section className="panel security-import-result" aria-labelledby="security-import-result-title" aria-live="polite">
          <div className="panel-head">
            <span className="panel-icon" aria-hidden="true">
              <Icon name="Check" size={18} />
            </span>
            <div>
              <h2 id="security-import-result-title">Import result</h2>
              <p>The latest run stays visible here; older runs are in the history below.</p>
            </div>
          </div>
          {!result ? (
            <p className="muted small">Run a preview or import to see counts, closed findings and bounded errors.</p>
          ) : (
            <>
              <div className="security-import-result-head">
                <div>
                  <p className="eyebrow-label">{result.connector_name}</p>
                  <h3>{result.dry_run ? 'Dry-run preview' : 'Import completed'}</h3>
                </div>
                <div className="security-import-badges">
                  <span className={'tag ' + statusTone(result.status)}>{result.status}</span>
                  {result.dry_run && <span className="tag tag-muted">dry run</span>}
                  {result.complete_snapshot && <span className="tag tag-muted">complete snapshot</span>}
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
                  ? 'Preview only. The counts above predict the import, but no domain rows were kept.'
                  : result.status === 'failed'
                    ? 'The failed run is recorded in history. Fix the file or mapping and try again.'
                    : 'The import is recorded in history and the readable status has been refreshed.'}
              </p>
              <div className="form-actions">
                <button type="button" className="btn btn-ghost" onClick={onGoStatus}>
                  View status
                </button>
              </div>
            </>
          )}
        </section>
      </div>

      <section className="panel" aria-labelledby="security-import-history-title">
        <div className="security-page-head security-import-history-head">
          <div>
            <h2 id="security-import-history-title">Imports</h2>
            <p>Newest first. Errors are bounded and never include row payloads or file contents.</p>
          </div>
          <div className="security-page-actions">
            <button type="button" className="btn btn-ghost" onClick={() => loadHistory(false)} disabled={historyLoading}>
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
            <button type="button" className="btn btn-ghost" onClick={() => loadHistory(true)} disabled={historyLoading}>
              {historyLoading ? 'Loading…' : 'Load older runs'}
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
