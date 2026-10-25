// Security finding detail, stored risk factors, and supporting evidence.
import { useEffect, useRef, useState } from 'react';
import { securityFindingRisk } from '../api';
import { Icon } from '../icons';
import { label, safeUrl, when } from '../securityFormat';
import type {
  SecurityFindingDetail,
  SecurityFindingEvidence,
  SecurityFindingWorkup,
  SecurityRiskBreakdown,
  SecurityRiskContribution,
} from '../securityTypes';
import { AdvisoryBlock, PatchBlock } from './SecurityEvidenceLists';
import { FindingTriage } from './FindingTriage';
import { RiskBadge, SeverityBadge, StatusBadge } from './RiskBadge';

function factorInput(row: SecurityRiskContribution): string {
  const input = row.input;
  switch (row.key) {
    case 'cvss':
      return typeof input === 'number' ? `CVSS ${input.toFixed(1)} of 10` : 'CVSS not imported';
    case 'exploit':
      return typeof input === 'number' ? `Exploit evidence ${input.toFixed(2)} of 1` : 'No exploit evidence';
    case 'criticality':
      return `Criticality ${label(typeof input === 'string' ? input : null)}`;
    case 'exposure':
      return `Exposure ${label(typeof input === 'string' ? input : null)}`;
    case 'data':
      return `Data classification ${label(typeof input === 'string' ? input : null)}`;
    case 'remediation_gap':
      return input === true ? 'A patch is linked' : 'No patch is linked';
    default:
      return 'Input';
  }
}

function FactorRow({ row }: { row: SecurityRiskContribution }) {
  const points = typeof row.points === 'number' && Number.isFinite(row.points) ? row.points : null;
  const ratio = points === null || row.max_points <= 0 ? 0 : Math.max(0, Math.min(1, points / row.max_points));
  return (
    <li className={'risk-factor' + (row.missing ? ' is-missing' : '')}>
      <div className="risk-factor-head">
        <span className="risk-factor-label">
          {row.label}
          {row.estimated && <span className="tag tag-warn">Estimated</span>}
          {row.missing && <span className="tag tag-warn">Missing input</span>}
        </span>
        <span className="risk-factor-points">
          {points === null ? '—' : points.toFixed(2)}
          <small> / {row.max_points.toFixed(0)}</small>
        </span>
      </div>
      <div className="risk-meter" aria-hidden="true">
        <span style={{ width: `${(ratio * 100).toFixed(1)}%` }} />
      </div>
      <p className="risk-factor-note">
        <span className="risk-factor-input">{factorInput(row)}</span>
        <span aria-hidden="true"> · </span>
        {row.note}
      </p>
    </li>
  );
}

function RiskPanel({ risk }: { risk?: SecurityRiskBreakdown | null }) {
  if (!risk) {
    return (
      <section className="panel" aria-labelledby="finding-risk-title">
        <div className="panel-head">
          <span className="panel-icon" aria-hidden="true">
            <Icon name="Layers" size={18} />
          </span>
          <div>
            <h2 id="finding-risk-title">Risk explanation</h2>
            <p>No risk-v1 score is stored for this finding yet.</p>
          </div>
        </div>
        <p className="security-note">
          Scores are created after a scanner or CVE import. An administrator can run a full recompute to backfill findings
          imported before scoring was enabled.
        </p>
      </section>
    );
  }

  const gaps = risk.contributions.filter((row) => row.points === null);
  return (
    <section className="panel finding-risk-panel" aria-labelledby="finding-risk-title">
      <div className="panel-head">
        <span className="panel-icon" aria-hidden="true">
          <Icon name="Layers" size={18} />
        </span>
        <div>
          <h2 id="finding-risk-title">Risk explanation</h2>
          <p>
            Every factor, its input and its contribution. The total is the stored score; this view never recomputes it.
          </p>
        </div>
      </div>

      <div className="risk-summary">
        <div className="risk-score-mark">
          <span className="risk-score-value">{risk.score.toFixed(1)}</span>
          <span className={`risk-score-band is-${risk.band}`}>{label(risk.band)}</span>
        </div>
        <div className="risk-summary-meta">
          <p className="mono">{risk.algorithm}</p>
          <p className="muted small">Computed {when(risk.computed_at)}</p>
          <p className={risk.complete ? 'security-note' : 'security-note is-warn'}>
            {risk.complete
              ? 'All inputs were present, so the stored score is complete.'
              : risk.cvss_estimated
                ? 'CVSS was estimated from the scanner severity because no CVSS score was imported.'
                : 'One or more asset inputs were missing, so the unknown default was used.'}
          </p>
        </div>
      </div>

      {risk.missing_inputs.length > 0 && (
        <p className="alert alert-warn" role="status">
          Missing inputs: {risk.missing_inputs.map(label).join(', ')}. The unknown default is named on each affected factor.
        </p>
      )}
      {gaps.length > 0 && (
        <p className="security-note">
          {gaps.length} factor{gaps.length === 1 ? '' : 's'} cannot be explained from the stored factors. Recompute the
          scores to rebuild the explanation.
        </p>
      )}

      <ol className="risk-factor-list">
        {risk.contributions.map((row) => (
          <FactorRow key={row.key} row={row} />
        ))}
      </ol>
    </section>
  );
}

function EvidencePanel({ evidence }: { evidence?: SecurityFindingEvidence }) {
  if (!evidence) return null;
  const vulnerability = evidence.vulnerability;
  const source = safeUrl(vulnerability?.source_url);
  return (
    <section className="panel" aria-labelledby="finding-evidence-title">
      <div className="panel-head">
        <span className="panel-icon" aria-hidden="true">
          <Icon name="Shield" size={18} />
        </span>
        <div>
          <h2 id="finding-evidence-title">Evidence</h2>
          <p>Records the score used, not raw scanner payloads or encrypted finding text.</p>
        </div>
      </div>

      {vulnerability ? (
        <div className="finding-evidence-block">
          <div className="finding-evidence-head">
            <b className="mono">{vulnerability.canonical_id}</b>
            <SeverityBadge severity={vulnerability.severity} />
            {vulnerability.kev && <span className="tag tag-bad">KEV</span>}
          </div>
          {vulnerability.title && <p className="finding-evidence-title">{vulnerability.title}</p>}
          {vulnerability.description && <p className="finding-evidence-desc">{vulnerability.description}</p>}
          <dl className="sec-facts finding-evidence-facts">
            <div>
              <dt>CVSS</dt>
              <dd>
                {typeof vulnerability.cvss_score === 'number'
                  ? `${vulnerability.cvss_score.toFixed(1)}${vulnerability.cvss_version ? ` (${vulnerability.cvss_version})` : ''}`
                  : 'Not imported'}
              </dd>
            </div>
            <div>
              <dt>EPSS</dt>
              <dd>
                {typeof vulnerability.epss_score === 'number'
                  ? `${(vulnerability.epss_score * 100).toFixed(1)}%`
                  : 'Not imported'}
              </dd>
            </div>
            <div>
              <dt>Known exploited</dt>
              <dd>{vulnerability.kev ? 'Yes' : 'No'}</dd>
            </div>
            <div>
              <dt>Published</dt>
              <dd>{when(vulnerability.published_at)}</dd>
            </div>
          </dl>
          {source && (
            <a className="sec-citation-link" href={source} target="_blank" rel="noopener noreferrer">
              Open source <Icon name="Globe" size={12} />
            </a>
          )}
        </div>
      ) : (
        <p className="security-note">
          No CVE is linked to this finding. The score estimates CVSS from the scanner severity instead.
        </p>
      )}

      <PatchBlock patches={evidence.patches} />
      <AdvisoryBlock advisories={evidence.advisories} />

      <div className="finding-evidence-block">
        <h3 className="eyebrow-label">Observations &amp; scanner</h3>
        <dl className="sec-facts finding-evidence-facts">
          <div>
            <dt>Observed</dt>
            <dd>
              {evidence.observations.count} time{evidence.observations.count === 1 ? '' : 's'}
            </dd>
          </div>
          <div>
            <dt>First observed</dt>
            <dd>{when(evidence.observations.first_observed_at)}</dd>
          </div>
          <div>
            <dt>Last observed</dt>
            <dd>{when(evidence.observations.last_observed_at)}</dd>
          </div>
          <div>
            <dt>Connector</dt>
            <dd>{evidence.scanner.connector || '—'}</dd>
          </div>
          <div>
            <dt>Scanner severity</dt>
            <dd>{label(evidence.scanner.severity)}</dd>
          </div>
          <div>
            <dt>Port / service</dt>
            <dd>
              {[
                evidence.scanner.port != null ? String(evidence.scanner.port) : null,
                evidence.scanner.protocol,
                evidence.scanner.service,
              ]
                .filter(Boolean)
                .join(' · ') || '—'}
            </dd>
          </div>
        </dl>
        {evidence.scanner.last_seen_estimated && (
          <p className="security-note">The last-seen value was estimated by the import from the scan time.</p>
        )}
      </div>
    </section>
  );
}

function HistoryPanel({ finding }: { finding: SecurityFindingDetail }) {
  const history = finding.history || [];
  return (
    <section className="panel" aria-labelledby="finding-history-title">
      <div className="panel-head">
        <span className="panel-icon" aria-hidden="true">
          <Icon name="History" size={18} />
        </span>
        <div>
          <h2 id="finding-history-title">History</h2>
          <p>Visible status events, newest first. Comments and remediation recommendations stay out of this read model.</p>
        </div>
      </div>
      {history.length === 0 ? (
        <p className="security-note">No status history has been recorded for this finding.</p>
      ) : (
        <ol className="finding-history">
          {history.map((event) => (
            <li key={event.id}>
              <span className="finding-history-when mono">{when(event.created_at)}</span>
              <span className="finding-history-event">
                {label(event.event)}
                {event.from_status || event.to_status ? (
                  <small className="muted">
                    {' '}
                    {label(event.from_status)} → {label(event.to_status)}
                  </small>
                ) : null}
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function AssetPanel({ finding }: { finding: SecurityFindingDetail }) {
  const asset = finding.asset;
  return (
    <section className="panel finding-rail-panel" aria-labelledby="finding-asset-title">
      <div className="panel-head">
        <span className="panel-icon" aria-hidden="true">
          <Icon name="Cpu" size={18} />
        </span>
        <div>
          <h2 id="finding-asset-title">Asset</h2>
          <p>The inventory record this score used. Asset facts are readable only when their finding is.</p>
        </div>
      </div>
      {asset ? (
        <dl className="sec-facts">
          <div>
            <dt>Name</dt>
            <dd>{asset.name}</dd>
          </div>
          {asset.asset_key && (
            <div>
              <dt>Key</dt>
              <dd className="mono">{asset.asset_key}</dd>
            </div>
          )}
          <div>
            <dt>Kind</dt>
            <dd>{label(asset.kind)}</dd>
          </div>
          {asset.business_unit && (
            <div>
              <dt>Business unit</dt>
              <dd>{asset.business_unit}</dd>
            </div>
          )}
          <div>
            <dt>Criticality</dt>
            <dd>{label(asset.criticality)}</dd>
          </div>
          <div>
            <dt>Exposure</dt>
            <dd>{label(asset.exposure)}</dd>
          </div>
          <div>
            <dt>Data classification</dt>
            <dd>{label(asset.data_classification)}</dd>
          </div>
          <div>
            <dt>Environment</dt>
            <dd>{label(asset.environment)}</dd>
          </div>
          <div>
            <dt>Last seen</dt>
            <dd>{when(asset.last_seen)}</dd>
          </div>
        </dl>
      ) : (
        <p className="security-note">The asset record is no longer readable.</p>
      )}
    </section>
  );
}

function RemediationPanel({ finding }: { finding: SecurityFindingDetail }) {
  const tasks = finding.remediation_tasks || [];
  return (
    <section className="panel finding-rail-panel" aria-labelledby="finding-remediation-title">
      <div className="panel-head">
        <span className="panel-icon" aria-hidden="true">
          <Icon name="Shield" size={18} />
        </span>
        <div>
          <h2 id="finding-remediation-title">Remediation</h2>
          <p>Task metadata only. This view cannot approve or change a remediation.</p>
        </div>
      </div>
      {tasks.length === 0 ? (
        <p className="security-note">No remediation task has been proposed for this finding.</p>
      ) : (
        <ul className="finding-tasks">
          {tasks.map((task) => (
            <li key={task.id}>
              <div className="finding-task-head">
                <StatusBadge status={task.status} />
                {task.external_ticket_id && <span className="mono">{task.external_ticket_id}</span>}
              </div>
              <p className="muted small">
                Created {when(task.created_at)}
                {task.approved_at ? ` · approved ${when(task.approved_at)}` : ''}
              </p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

type Props = {
  reference: string;
  onBack: () => void;
  onOpenAsset?: (id: number) => void;
  onOpenCve?: (reference: string) => void;
  onChanged?: () => void;
};

/** One readable finding: its stored score explained factor by factor, with the evidence and status around it. */
export function FindingDetail({ reference, onBack, onOpenAsset, onOpenCve, onChanged }: Props) {
  const [workup, setWorkup] = useState<SecurityFindingWorkup | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');
    setWorkup(null);
    securityFindingRisk(reference)
      .then((result) => {
        if (cancelled) return;
        setWorkup(result);
      })
      .catch((caught: any) => {
        if (cancelled) return;
        setError(
          caught?.status === 404
            ? 'This finding is no longer readable or does not exist.'
            : caught?.message || 'The finding could not be loaded.',
        );
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [reference]);

  useEffect(() => {
    rootRef.current?.focus();
  }, [reference, loading]);

  const refresh = () => {
    securityFindingRisk(reference)
      .then((result) => setWorkup(result))
      .catch(() => undefined);
  };

  const triageSaved = () => {
    refresh();
    onChanged?.();
  };

  const finding = workup?.finding;
  return (
    <div className="finding-detail" ref={rootRef} tabIndex={-1}>
      <button type="button" className="text-btn finding-back" onClick={onBack}>
        <Icon name="Chevron" size={14} className="finding-back-icon" />
        All findings
      </button>

      {loading ? (
        <p className="stage finding-stage">
          <span className="spinner" aria-hidden="true" />
          Loading the finding…
        </p>
      ) : error ? (
        <div className="empty-state finding-error" role="alert">
          <div className="empty-state-top">
            <span className="empty-icon" aria-hidden="true">
              <Icon name="Lock" size={21} />
            </span>
            <div>
              <h2>Finding unavailable</h2>
              <p>{error}</p>
            </div>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onBack}>
            Back to the queue
          </button>
        </div>
      ) : finding ? (
        <>
          <header className="security-page-head finding-detail-head">
            <div>
              <p className="eyebrow-label">
                {finding.cve_id && onOpenCve ? (
                  <button type="button" className="eyebrow-jump" onClick={() => onOpenCve(finding.cve_id!)}>
                    {finding.cve_id} <Icon name="Chevron" size={11} />
                  </button>
                ) : (
                  finding.cve_id || 'No linked CVE'
                )}
              </p>
              <h2>{finding.title || finding.external_id}</h2>
              <p className="finding-detail-id mono">{finding.external_id}</p>
              <div className="finding-detail-badges">
                <RiskBadge risk={finding.risk} />
                <SeverityBadge severity={finding.scanner_severity} />
                <StatusBadge status={finding.status} />
                {finding.stale && <span className="tag tag-warn">Stale</span>}
              </div>
            </div>
            <div className="security-page-actions finding-detail-links">
              {finding.asset?.name &&
                (onOpenAsset && finding.asset.id ? (
                  <button
                    type="button"
                    className="tag tag-muted tag-jump"
                    onClick={() => onOpenAsset(finding.asset!.id)}
                  >
                    {finding.asset.name} <Icon name="Chevron" size={11} />
                  </button>
                ) : (
                  <span className="tag tag-muted">{finding.asset.name}</span>
                ))}
              {finding.stale && <span className="muted small">Last seen {when(finding.last_seen)}</span>}
            </div>
          </header>

          <div className="finding-detail-grid">
            <div className="finding-detail-main">
              <RiskPanel risk={workup?.risk} />
              <EvidencePanel evidence={workup?.evidence} />
              <HistoryPanel finding={finding} />
            </div>
            <aside className="finding-detail-rail" aria-label="Finding context">
              {workup?.triage && (
                <FindingTriage options={workup.triage} onSaved={triageSaved} onReload={refresh} />
              )}
              <AssetPanel finding={finding} />
              <RemediationPanel finding={finding} />
            </aside>
          </div>
        </>
      ) : (
        <p className="security-note">The finding could not be loaded.</p>
      )}
    </div>
  );
}
