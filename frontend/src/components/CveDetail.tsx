// CVE metadata, affected readable assets, and linked advisories.
import { useEffect, useRef, useState } from 'react';
import { securityVulnerabilityDetail } from '../api';
import { Icon } from '../icons';
import { label, safeUrl, when } from '../securityFormat';
import type { SecurityCveDetail as CveDetailResponse } from '../securityTypes';
import { RiskBadge, SeverityBadge } from './RiskBadge';
import { AdvisoryBlock, PatchBlock } from './SecurityEvidenceLists';

type Props = {
  reference: string;
  onBack: () => void;
  onOpenAsset: (id: number) => void;
  onOpenQueue: (reference: string) => void;
};

/** One CVE: public metadata, the readable assets it affects, and its patches and advisories. */
export function CveDetail({ reference, onBack, onOpenAsset, onOpenQueue }: Props) {
  const [detail, setDetail] = useState<CveDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');
    setDetail(null);
    securityVulnerabilityDetail(reference)
      .then((result) => {
        if (!cancelled) setDetail(result);
      })
      .catch((caught: any) => {
        if (cancelled) return;
        setError(
          caught?.status === 404
            ? 'This vulnerability does not exist or its reference is not readable.'
            : caught?.message || 'The vulnerability could not be loaded.',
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

  const cve = detail?.cve;
  const source = safeUrl(cve?.source_url);
  const assets = detail?.affected_assets || [];

  return (
    <div className="record-detail cve-detail" ref={rootRef} tabIndex={-1}>
      <button type="button" className="text-btn finding-back" onClick={onBack}>
        <Icon name="Chevron" size={14} className="finding-back-icon" />
        Back
      </button>

      {loading ? (
        <p className="stage finding-stage">
          <span className="spinner" aria-hidden="true" />
          Loading the vulnerability…
        </p>
      ) : error ? (
        <div className="empty-state finding-error" role="alert">
          <div className="empty-state-top">
            <span className="empty-icon" aria-hidden="true">
              <Icon name="Lock" size={21} />
            </span>
            <div>
              <h2>Vulnerability unavailable</h2>
              <p>{error}</p>
            </div>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onBack}>
            Back
          </button>
        </div>
      ) : cve ? (
        <>
          <header className="security-page-head finding-detail-head">
            <div>
              <p className="eyebrow-label">Vulnerability</p>
              <h2>{cve.title || cve.canonical_id}</h2>
              {cve.title && <p className="finding-detail-id mono">{cve.canonical_id}</p>}
              <div className="finding-detail-badges">
                <SeverityBadge severity={cve.severity} />
                {cve.kev && <span className="tag tag-bad">Known exploited</span>}
                {cve.status && <span className="tag tag-muted">{label(cve.status)}</span>}
              </div>
            </div>
            <div className="security-page-actions finding-detail-links">
              <button type="button" className="text-btn" onClick={() => onOpenQueue(cve.canonical_id)}>
                View findings <Icon name="Chevron" size={13} />
              </button>
              {source && (
                <a className="sec-citation-link" href={source} target="_blank" rel="noopener noreferrer">
                  Open source <Icon name="Globe" size={12} />
                </a>
              )}
            </div>
          </header>

          <div className="finding-detail-grid">
            <div className="finding-detail-main">
              <section className="panel" aria-labelledby="cve-summary-title">
                <div className="panel-head">
                  <span className="panel-icon" aria-hidden="true">
                    <Icon name="Shield" size={18} />
                  </span>
                  <div>
                    <h2 id="cve-summary-title">Summary</h2>
                    <p>Public vulnerability metadata, shared by every asset the CVE touches.</p>
                  </div>
                </div>
                {cve.description ? (
                  <p className="finding-evidence-desc">{cve.description}</p>
                ) : (
                  <p className="security-note">No description was imported for this vulnerability.</p>
                )}
                <dl className="sec-facts finding-evidence-facts cve-facts">
                  <div>
                    <dt>CVSS</dt>
                    <dd>
                      {typeof cve.cvss_score === 'number'
                        ? `${cve.cvss_score.toFixed(1)}${cve.cvss_version ? ` (${cve.cvss_version})` : ''}`
                        : 'Not imported'}
                    </dd>
                  </div>
                  <div>
                    <dt>EPSS</dt>
                    <dd>
                      {typeof cve.epss_score === 'number'
                        ? `${(cve.epss_score * 100).toFixed(1)}%`
                        : 'Not imported'}
                    </dd>
                  </div>
                  <div>
                    <dt>Known exploited</dt>
                    <dd>{cve.kev ? 'Yes' : 'No'}</dd>
                  </div>
                  <div>
                    <dt>Published</dt>
                    <dd>{when(cve.published_at)}</dd>
                  </div>
                  <div>
                    <dt>Modified</dt>
                    <dd>{when(cve.modified_at)}</dd>
                  </div>
                  <div>
                    <dt>Status</dt>
                    <dd>{label(cve.status)}</dd>
                  </div>
                </dl>
                {cve.cvss_vector && (
                  <p className="cve-vector mono">
                    <span className="eyebrow-label">Vector</span> {cve.cvss_vector}
                  </p>
                )}
              </section>

              <section className="panel" aria-labelledby="cve-assets-title">
                <div className="panel-head">
                  <span className="panel-icon" aria-hidden="true">
                    <Icon name="Cpu" size={18} />
                  </span>
                  <div>
                    <h2 id="cve-assets-title">Affected assets</h2>
                    <p>
                      {detail.affected_asset_count.toLocaleString()} readable asset
                      {detail.affected_asset_count === 1 ? '' : 's'} with a fresh active finding for this CVE, strongest
                      stored score first.
                    </p>
                  </div>
                </div>

                {!detail.affected_assets_complete && (
                  <p className="security-note is-warn" role="status">
                    Some active findings for this CVE are on assets outside your scope. The list and count cover only
                    readable assets.
                  </p>
                )}

                {assets.length === 0 ? (
                  <p className="security-note">
                    No readable asset currently has a fresh active finding for this CVE.
                  </p>
                ) : (
                  <ul className="cve-assets">
                    {assets.map((asset) => (
                      <li key={asset.id}>
                        <button type="button" className="cve-asset-row" onClick={() => onOpenAsset(asset.id)}>
                          <span className="sr-only">Open asset </span>
                          <span className="cve-asset-main">
                            <span className="cve-asset-name">{asset.name}</span>
                            <span className="cve-asset-meta">
                              {[
                                asset.asset_key && asset.asset_key !== asset.name ? asset.asset_key : null,
                                asset.criticality ? label(asset.criticality) : null,
                                asset.environment ? label(asset.environment) : null,
                              ]
                                .filter(Boolean)
                                .join(' · ')}
                            </span>
                          </span>
                          <span className="cve-asset-count">
                            {asset.active_findings} active
                          </span>
                          {asset.highest_risk ? (
                            <RiskBadge risk={asset.highest_risk} />
                          ) : (
                            <span className="sec-badge sec-risk-unscored">Unscored</span>
                          )}
                          <Icon name="Chevron" size={16} className="finding-chevron" />
                        </button>
                      </li>
                    ))}
                  </ul>
                )}

                {detail.affected_assets_truncated && (
                  <p className="security-note">
                    Showing the {assets.length} highest-risk readable assets. The findings queue lists every readable
                    finding for this CVE.
                  </p>
                )}
              </section>

              <section className="panel" aria-labelledby="cve-remediation-title">
                <div className="panel-head">
                  <span className="panel-icon" aria-hidden="true">
                    <Icon name="Layers" size={18} />
                  </span>
                  <div>
                    <h2 id="cve-remediation-title">Patches and advisories</h2>
                    <p>Public vendor metadata linked to this vulnerability. Links open only http or https sources.</p>
                  </div>
                </div>
                <PatchBlock patches={detail.patches} />
                <AdvisoryBlock advisories={detail.advisories} />
              </section>
            </div>

            <aside className="finding-detail-rail" aria-label="Vulnerability context">
              <section className="panel finding-rail-panel" aria-labelledby="cve-scope-title">
                <div className="panel-head">
                  <span className="panel-icon" aria-hidden="true">
                    <Icon name="Filter" size={18} />
                  </span>
                  <div>
                    <h2 id="cve-scope-title">Reading scope</h2>
                    <p>Affected counts and asset names are computed from the records your account can read.</p>
                  </div>
                </div>
                <dl className="sec-facts">
                  <div>
                    <dt>Readable affected assets</dt>
                    <dd>{detail.affected_asset_count.toLocaleString()}</dd>
                  </div>
                  <div>
                    <dt>Scope complete</dt>
                    <dd>{detail.affected_assets_complete ? 'Yes' : 'No'}</dd>
                  </div>
                  <div>
                    <dt>Shown here</dt>
                    <dd>{assets.length.toLocaleString()}</dd>
                  </div>
                </dl>
                <p className="security-note">
                  The queue applies the same scope. A hidden asset is absent from the count rather than replaced by a
                  placeholder.
                </p>
              </section>
            </aside>
          </div>
        </>
      ) : (
        <p className="security-note">The vulnerability could not be loaded.</p>
      )}
    </div>
  );
}
