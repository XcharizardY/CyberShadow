// Risk-ordered security findings queue and its navigation callbacks.
import { useEffect, useRef, useState } from 'react';
import { securityExportRiskQueue, securityRiskQueue } from '../api';
import { Icon } from '../icons';
import type { SecurityRiskQueue, SecurityRiskQueueItem } from '../securityTypes';
import { AssetDetail } from './AssetDetail';
import { CveDetail } from './CveDetail';
import { FindingDetail } from './FindingDetail';
import { FindingRow } from './FindingRow';

const PAGE_SIZE = 25;

const BANDS = [
  { value: '', label: 'All bands' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
] as const;

const STATUSES = [
  { value: '', label: 'Active findings' },
  { value: 'open', label: 'Open' },
  { value: 'triaged', label: 'Triaged' },
  { value: 'remediated', label: 'Remediated' },
  { value: 'accepted_risk', label: 'Accepted risk' },
  { value: 'false_positive', label: 'False positive' },
  { value: 'closed', label: 'Closed' },
] as const;

const COUNT_ROWS = ['critical', 'high', 'medium', 'low', 'unscored'] as const;

type Filters = {
  asset: string;
  cve: string;
  band: string;
  status: string;
};

const EMPTY_FILTERS: Filters = { asset: '', cve: '', band: '', status: '' };

type View =
  | { kind: 'finding'; reference: string }
  | { kind: 'asset'; id: number }
  | { kind: 'cve'; reference: string };

type Props = {
  isAdmin: boolean;
  onGoImport: () => void;
};

/** The readable findings queue, ordered by risk-v1, with drill-downs into findings, assets and CVEs. */
export function FindingsTable({ isAdmin, onGoImport }: Props) {
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS);
  const [applied, setApplied] = useState<Filters>(EMPTY_FILTERS);
  const [version, setVersion] = useState(0);
  const [queue, setQueue] = useState<SecurityRiskQueue | null>(null);
  const [rows, setRows] = useState<SecurityRiskQueueItem[]>([]);
  const [nextOffset, setNextOffset] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState('');
  const [exportNotice, setExportNotice] = useState('');
  const [view, setView] = useState<View | null>(null);
  const [trail, setTrail] = useState<View[]>([]);
  const requestID = useRef(0);
  const rowRefs = useRef(new Map<string, HTMLButtonElement>());
  const lastSelected = useRef<string | null>(null);
  const restoreFocus = useRef(false);

  const load = async (reset: boolean) => {
    const current = ++requestID.current;
    setLoading(true);
    if (reset) setRows([]);
    try {
      const page = await securityRiskQueue({
        asset_identifier: applied.asset.trim() || undefined,
        cve_id: applied.cve.trim() || undefined,
        band: applied.band || undefined,
        status: applied.status || undefined,
        limit: PAGE_SIZE,
        offset: reset ? 0 : nextOffset ?? 0,
      });
      if (current !== requestID.current) return;
      setQueue(page);
      setRows((currentRows) => (reset ? page.findings : [...currentRows, ...page.findings]));
      setNextOffset(page.next_offset);
      setError('');
    } catch (caught: any) {
      if (current !== requestID.current) return;
      setError(caught?.message || 'The findings queue could not be loaded.');
    } finally {
      if (current === requestID.current) setLoading(false);
    }
  };

  useEffect(() => {
    void load(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [applied, version]);

  useEffect(() => {
    if (!view && !loading && restoreFocus.current) {
      const target =
        rowRefs.current.get(lastSelected.current || '') ?? rowRefs.current.values().next().value;
      if (target) {
        target.focus();
        restoreFocus.current = false;
      }
    }
  }, [view, loading, rows]);

  const apply = (event: React.FormEvent) => {
    event.preventDefault();
    setApplied({ ...filters });
    setExportNotice('');
    setExportError('');
    setVersion((current) => current + 1);
  };

  const reset = () => {
    setFilters(EMPTY_FILTERS);
    setApplied(EMPTY_FILTERS);
    setExportNotice('');
    setExportError('');
    setVersion((current) => current + 1);
  };

  const exportCsv = async () => {
    if (exporting) return;
    setExporting(true);
    setExportError('');
    setExportNotice('');
    try {
      const file = await securityExportRiskQueue({
        asset_identifier: applied.asset.trim() || undefined,
        cve_id: applied.cve.trim() || undefined,
        band: applied.band || undefined,
        status: applied.status || undefined,
      });
      const url = URL.createObjectURL(file.blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = file.filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 0);
      const count = `${file.rows.toLocaleString()} row${file.rows === 1 ? '' : 's'}`;
      setExportNotice(
        file.truncated
          ? `Exported the first ${count} of ${file.total.toLocaleString()} matching findings. Narrow the filters to export the rest.`
          : `Exported ${count} with the applied filters.`,
      );
    } catch (caught: any) {
      setExportError(caught?.message || 'The CSV export could not be created.');
    } finally {
      setExporting(false);
    }
  };

  const open = (reference: string) => {
    lastSelected.current = reference;
    setTrail((current) => (view ? [...current, view] : []));
    setView({ kind: 'finding', reference });
  };

  const push = (next: View) => {
    if (view) setTrail((current) => [...current, view]);
    setView(next);
  };

  const back = () => {
    const previous = trail[trail.length - 1] ?? null;
    setTrail(trail.slice(0, -1));
    setView(previous);
    if (!previous) restoreFocus.current = true;
  };

  const showQueue = (nextFilters: Partial<Filters>) => {
    const next = { ...applied, ...nextFilters };
    setFilters(next);
    setApplied(next);
    setTrail([]);
    setView(null);
    setRows([]);
    setNextOffset(null);
    setLoading(true);
    setVersion((value) => value + 1);
    restoreFocus.current = true;
  };

  const chooseCandidate = (name: string) => {
    const next = { ...applied, asset: name };
    setFilters((current) => ({ ...current, asset: name }));
    setApplied(next);
    setVersion((value) => value + 1);
  };

  if (view?.kind === 'finding') {
    return (
      <FindingDetail
        reference={view.reference}
        onBack={back}
        onOpenAsset={(id) => push({ kind: 'asset', id })}
        onOpenCve={(reference) => push({ kind: 'cve', reference })}
        onChanged={() => setVersion((current) => current + 1)}
      />
    );
  }
  if (view?.kind === 'asset') {
    return (
      <AssetDetail
        assetId={view.id}
        onBack={back}
        onOpenFinding={open}
        onOpenQueue={(identifier) => showQueue({ asset: identifier })}
      />
    );
  }
  if (view?.kind === 'cve') {
    return (
      <CveDetail
        reference={view.reference}
        onBack={back}
        onOpenAsset={(id) => push({ kind: 'asset', id })}
        onOpenQueue={(reference) => showQueue({ cve: reference })}
      />
    );
  }

  const bandCounts = queue?.band_counts;
  const filtersActive = Boolean(applied.asset || applied.cve || applied.band || applied.status);
  const candidates = queue?.candidates || [];

  return (
    <div className="findings-page">
      <header className="security-page-head">
        <div>
          <h2>Findings queue</h2>
          <p>
            Readable findings ordered by the stored <span className="mono">risk-v1</span> score. Unscored findings sort
            last; every row states what moved its score and which inputs are missing.
          </p>
        </div>
        <div className="security-page-actions">
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => setVersion((current) => current + 1)}
            disabled={loading}
          >
            <Icon name="Refresh" size={15} /> {loading ? 'Loading…' : 'Refresh'}
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => void exportCsv()}
            disabled={exporting || loading || (queue?.total_visible ?? 0) === 0}
            title="Download the readable findings matching the applied filters as a CSV attachment"
          >
            <Icon name="Download" size={15} /> {exporting ? 'Preparing…' : 'Export CSV'}
          </button>
        </div>
      </header>

      <div className="risk-band-strip" role="group" aria-label="Readable active findings by risk band">
        {COUNT_ROWS.map((band) => (
          <div className={`risk-band-tile is-${band}`} key={band}>
            <span className="risk-band-count">{bandCounts ? bandCounts[band] : '—'}</span>
            <span className="risk-band-name">{band === 'unscored' ? 'Unscored' : band}</span>
          </div>
        ))}
      </div>
      <p className="security-note findings-count-note">
        Band counts cover every readable active finding, not only the current page or filters.
      </p>

      <form className="filters findings-filters" onSubmit={apply} aria-label="Finding filters">
        <div className="field">
          <label htmlFor="finding-filter-asset">Asset</label>
          <input
            id="finding-filter-asset"
            value={filters.asset}
            onChange={(event) => setFilters({ ...filters, asset: event.target.value })}
            maxLength={500}
            autoComplete="off"
            placeholder="key, name or hostname"
          />
        </div>
        <div className="field">
          <label htmlFor="finding-filter-cve">CVE</label>
          <input
            id="finding-filter-cve"
            value={filters.cve}
            onChange={(event) => setFilters({ ...filters, cve: event.target.value })}
            maxLength={80}
            autoComplete="off"
            placeholder="CVE-2026-…"
          />
        </div>
        <div className="field">
          <label htmlFor="finding-filter-band">Risk band</label>
          <select
            id="finding-filter-band"
            value={filters.band}
            onChange={(event) => setFilters({ ...filters, band: event.target.value })}
          >
            {BANDS.map((option) => (
              <option value={option.value} key={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="finding-filter-status">Status</label>
          <select
            id="finding-filter-status"
            value={filters.status}
            onChange={(event) => setFilters({ ...filters, status: event.target.value })}
          >
            {STATUSES.map((option) => (
              <option value={option.value} key={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
        <div className="filters-actions">
          <button className="btn btn-primary" type="submit" disabled={loading}>
            Apply
          </button>
          <button className="btn btn-ghost" type="button" onClick={reset} disabled={loading || !filtersActive}>
            Reset
          </button>
        </div>
      </form>

      <details className="findings-export-help">
        <summary>What the CSV contains</summary>
        <p>
          The export mirrors the applied filters and the queue order. Columns: finding id, asset, asset id, CVE,
          title, status, scanner severity, risk score, risk band, top driver, missing inputs, estimated CVSS,
          stale, first seen, last seen and resolved date. Cells that begin with a spreadsheet formula character
          are prefixed with an apostrophe. If more rows match than one file can carry, the page says so instead
          of implying a complete export.
        </p>
      </details>

      {exportError && (
        <p className="alert alert-error" role="alert">
          {exportError}
        </p>
      )}

      {exportNotice && (
        <p className="security-note findings-export-notice" role="status">
          {exportNotice}
        </p>
      )}

      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}

      {candidates.length > 0 && (
        <section className="panel findings-ambiguous" aria-labelledby="finding-ambiguous-title">
          <div className="panel-head">
            <span className="panel-icon" aria-hidden="true">
              <Icon name="Filter" size={18} />
            </span>
            <div>
              <h2 id="finding-ambiguous-title">Several readable assets match</h2>
              <p>Choose one asset to narrow the queue. Records outside your scope are not searched or counted.</p>
            </div>
          </div>
          <div className="finding-candidates">
            {candidates.map((candidate) => (
              <button
                type="button"
                className="btn btn-ghost"
                key={candidate.id}
                onClick={() => chooseCandidate(candidate.name)}
              >
                {candidate.name}
                {candidate.asset_key && candidate.asset_key !== candidate.name && (
                  <span className="muted mono">{candidate.asset_key}</span>
                )}
              </button>
            ))}
          </div>
        </section>
      )}

      <section className="panel findings-panel" aria-labelledby="findings-title">
        <div className="panel-head">
          <span className="panel-icon" aria-hidden="true">
            <Icon name="Shield" size={18} />
          </span>
          <div>
            <h2 id="findings-title">Readable findings</h2>
            <p>
              {queue
                ? `${queue.total_visible.toLocaleString()} finding${queue.total_visible === 1 ? '' : 's'} match the current filters.`
                : 'Loading the readable queue.'}
            </p>
          </div>
        </div>

        {loading && rows.length === 0 ? (
          <p className="stage">
            <span className="spinner" aria-hidden="true" />
            Loading the readable queue…
          </p>
        ) : rows.length === 0 ? (
          <div className="empty-state findings-empty">
            <div className="empty-state-top">
              <span className="empty-icon" aria-hidden="true">
                <Icon name="Shield" size={21} />
              </span>
              <div>
                <h2>{filtersActive ? 'No findings match these filters' : 'No readable findings yet'}</h2>
                <p>
                  {filtersActive
                    ? 'Clear the filters to return to the full readable queue. Counts above still cover every readable active finding.'
                    : 'Scanner findings appear here after an administrator imports data. risk-v1 scores are created during the import and can be rebuilt from Status.'}
                </p>
              </div>
            </div>
            {filtersActive ? (
              <button type="button" className="btn btn-ghost" onClick={reset}>
                Clear filters
              </button>
            ) : (
              isAdmin && (
                <button type="button" className="btn btn-ghost" onClick={onGoImport}>
                  <Icon name="Upload" size={15} /> Import scanner data
                </button>
              )
            )}
          </div>
        ) : (
          <ul className="finding-list">
            {rows.map((item) => (
              <FindingRow
                key={item.id}
                item={item}
                onOpen={open}
                registerRef={(reference, node) => {
                  if (node) rowRefs.current.set(reference, node);
                  else rowRefs.current.delete(reference);
                }}
              />
            ))}
          </ul>
        )}

        <div className="findings-pager">
          <span className="muted small" aria-live="polite">
            {loading
              ? 'Loading findings…'
              : `Showing ${rows.length.toLocaleString()} of ${(queue?.total_visible ?? 0).toLocaleString()} readable findings`}
          </span>
          {nextOffset !== null && (
            <button type="button" className="btn btn-ghost" onClick={() => void load(false)} disabled={loading}>
              {loading ? 'Loading…' : 'Load more'}
            </button>
          )}
        </div>
      </section>

      <p className="rail-note">
        Triage is the only write here: a folder manager or administrator can change status, owner or add a comment from
        a finding's workup. Scores are computed in code; the assistant can explain them but cannot change a score, a
        band or a finding.
      </p>
    </div>
  );
}
