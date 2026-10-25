// Readable security asset detail and its linked findings.
import { useEffect, useRef, useState } from 'react';
import { securityAsset } from '../api';
import { Icon } from '../icons';
import { label, when } from '../securityFormat';
import type { SecurityAssetDetail as AssetDetailResponse } from '../securityTypes';
import { FindingRow } from './FindingRow';
import { RiskBadge } from './RiskBadge';

const BANDS = ['critical', 'high', 'medium', 'low', 'unscored'] as const;
const STATUS_ORDER = ['open', 'triaged', 'remediated', 'accepted_risk', 'false_positive', 'closed'];

type Props = {
  assetId: number;
  onBack: () => void;
  onOpenFinding: (reference: string) => void;
  onOpenQueue: (identifier: string) => void;
};

/** One readable asset: inventory facts, active risk bands and the findings the queue drew from. */
export function AssetDetail({ assetId, onBack, onOpenFinding, onOpenQueue }: Props) {
  const [detail, setDetail] = useState<AssetDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');
    setDetail(null);
    securityAsset(assetId)
      .then((result) => {
        if (!cancelled) setDetail(result);
      })
      .catch((caught: any) => {
        if (cancelled) return;
        setError(
          caught?.status === 404
            ? 'This asset is no longer readable or does not exist.'
            : caught?.message || 'The asset could not be loaded.',
        );
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [assetId]);

  useEffect(() => {
    rootRef.current?.focus();
  }, [assetId, loading]);

  const asset = detail?.asset;
  const bands = detail?.active_risk_bands;
  const identifiers = detail?.identifiers || [];
  const recent = detail?.recent_findings || [];
  const statuses = STATUS_ORDER.filter((status) => (detail?.findings_by_status?.[status] ?? 0) > 0);
  const readableCount = detail?.readable_findings_count ?? 0;
  const queueIdentifier = asset?.asset_key || asset?.name || '';

  return (
    <div className="record-detail asset-detail" ref={rootRef} tabIndex={-1}>
      <button type="button" className="text-btn finding-back" onClick={onBack}>
        <Icon name="Chevron" size={14} className="finding-back-icon" />
        Back
      </button>

      {loading ? (
        <p className="stage finding-stage">
          <span className="spinner" aria-hidden="true" />
          Loading the asset…
        </p>
      ) : error ? (
        <div className="empty-state finding-error" role="alert">
          <div className="empty-state-top">
            <span className="empty-icon" aria-hidden="true">
              <Icon name="Lock" size={21} />
            </span>
            <div>
              <h2>Asset unavailable</h2>
              <p>{error}</p>
            </div>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onBack}>
            Back
          </button>
        </div>
      ) : asset ? (
        <>
          <header className="security-page-head finding-detail-head">
            <div>
              <p className="eyebrow-label">
                {asset.kind ? `Asset · ${label(asset.kind)}` : 'Asset'}
              </p>
              <h2>{asset.name}</h2>
              {asset.asset_key && asset.asset_key !== asset.name && (
                <p className="finding-detail-id mono">{asset.asset_key}</p>
              )}
              <div className="finding-detail-badges">
                <span className="sec-badge sec-intent">
                  <span className="sr-only">Criticality </span>
                  {label(asset.criticality)}
                </span>
                {asset.exposure && (
                  <span className="tag tag-muted">
                    <span className="sr-only">Exposure </span>
                    {label(asset.exposure)}
                  </span>
                )}
                {asset.environment && (
                  <span className="tag tag-muted">
                    <span className="sr-only">Environment </span>
                    {label(asset.environment)}
                  </span>
                )}
                {asset.status && <span className="tag tag-muted">{label(asset.status)}</span>}
              </div>
            </div>
            <div className="security-page-actions finding-detail-links">
              {queueIdentifier && (
                <button type="button" className="text-btn" onClick={() => onOpenQueue(queueIdentifier)}>
                  View findings <Icon name="Chevron" size={13} />
                </button>
              )}
            </div>
          </header>

          <div className="risk-band-strip asset-band-strip" role="group" aria-label="Active findings on this asset by risk band">
            {BANDS.map((band) => (
              <div className={`risk-band-tile is-${band}`} key={band}>
                <span className="risk-band-count">{bands ? bands[band] : '—'}</span>
                <span className="risk-band-name">{band === 'unscored' ? 'Unscored' : band}</span>
              </div>
            ))}
          </div>
          <p className="security-note findings-count-note">
            {detail?.active_findings_count ?? 0} active finding{detail?.active_findings_count === 1 ? '' : 's'} on this
            asset, in stored <span className="mono">risk-v1</span> bands. Stale findings are included; the queue marks them.
            {detail?.highest_active_risk ? (
              <>
                {' '}
                Strongest active score: <RiskBadge risk={detail.highest_active_risk} />.
              </>
            ) : null}
          </p>

          <div className="finding-detail-grid">
            <div className="finding-detail-main">
              <section className="panel" aria-labelledby="asset-inventory-title">
                <div className="panel-head">
                  <span className="panel-icon" aria-hidden="true">
                    <Icon name="Cpu" size={18} />
                  </span>
                  <div>
                    <h2 id="asset-inventory-title">Inventory</h2>
                    <p>Facts from the asset record. Hidden assets never appear in a readable finding or count.</p>
                  </div>
                </div>
                <dl className="sec-facts finding-evidence-facts">
                  <div>
                    <dt>Kind</dt>
                    <dd>{label(asset.kind)}</dd>
                  </div>
                  <div>
                    <dt>Business unit</dt>
                    <dd>{asset.business_unit || '—'}</dd>
                  </div>
                  <div>
                    <dt>Environment</dt>
                    <dd>{label(asset.environment)}</dd>
                  </div>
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
                    <dt>First seen</dt>
                    <dd>{when(asset.first_seen)}</dd>
                  </div>
                  <div>
                    <dt>Last seen</dt>
                    <dd>{when(asset.last_seen)}</dd>
                  </div>
                </dl>
              </section>

              {identifiers.length > 0 && (
                <section className="panel" aria-labelledby="asset-identifiers-title">
                  <div className="panel-head">
                    <span className="panel-icon" aria-hidden="true">
                      <Icon name="Globe" size={18} />
                    </span>
                    <div>
                      <h2 id="asset-identifiers-title">Identifiers</h2>
                      <p>Values the scanner or inventory attached to this asset. They are part of its readable record.</p>
                    </div>
                  </div>
                  <ul className="asset-identifiers">
                    {identifiers.map((identifier, index) => (
                      <li key={`${identifier.kind || 'id'}-${index}`}>
                        <span className="eyebrow-label">{label(identifier.kind || 'identifier')}</span>
                        <span className="mono">{identifier.value}</span>
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              <section className="panel" aria-labelledby="asset-findings-title">
                <div className="panel-head">
                  <span className="panel-icon" aria-hidden="true">
                    <Icon name="Shield" size={18} />
                  </span>
                  <div>
                    <h2 id="asset-findings-title">Recent findings</h2>
                    <p>
                      {readableCount > recent.length
                        ? `The newest ${recent.length} of ${readableCount.toLocaleString()} readable findings on this asset, regardless of status.`
                        : `${readableCount.toLocaleString()} readable finding${readableCount === 1 ? '' : 's'} on this asset, regardless of status.`}
                    </p>
                  </div>
                </div>
                {recent.length === 0 ? (
                  <p className="security-note">No readable finding has been recorded for this asset.</p>
                ) : (
                  <ul className="finding-list finding-list-compact">
                    {recent.map((finding) => (
                      <FindingRow key={finding.id} item={finding} onOpen={onOpenFinding} showAsset={false} />
                    ))}
                  </ul>
                )}
              </section>
            </div>

            <aside className="finding-detail-rail" aria-label="Asset context">
              <section className="panel finding-rail-panel" aria-labelledby="asset-scope-title">
                <div className="panel-head">
                  <span className="panel-icon" aria-hidden="true">
                    <Icon name="Layers" size={18} />
                  </span>
                  <div>
                    <h2 id="asset-scope-title">Reading scope</h2>
                    <p>Asset visibility follows the folder ACL. Findings outside your scope are not counted here.</p>
                  </div>
                </div>
                <dl className="sec-facts">
                  <div>
                    <dt>Readable findings</dt>
                    <dd>{readableCount.toLocaleString()}</dd>
                  </div>
                  <div>
                    <dt>Active</dt>
                    <dd>{(detail?.active_findings_count ?? 0).toLocaleString()}</dd>
                  </div>
                  <div>
                    <dt>Stale active</dt>
                    <dd>{(detail?.stale_active_findings ?? 0).toLocaleString()}</dd>
                  </div>
                </dl>
                {statuses.length > 0 && (
                  <div className="asset-status-list">
                    <p className="eyebrow-label">By status</p>
                    <dl className="sec-facts">
                      {statuses.map((status) => (
                        <div key={status}>
                          <dt>{label(status)}</dt>
                          <dd>{detail?.findings_by_status?.[status] ?? 0}</dd>
                        </div>
                      ))}
                    </dl>
                  </div>
                )}
              </section>
            </aside>
          </div>
        </>
      ) : (
        <div className="empty-state finding-error" role="alert">
          <div className="empty-state-top">
            <span className="empty-icon" aria-hidden="true">
              <Icon name="Lock" size={21} />
            </span>
            <div>
              <h2>Asset unavailable</h2>
              <p>This asset is no longer readable or does not exist.</p>
            </div>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onBack}>
            Back
          </button>
        </div>
      )}
    </div>
  );
}
