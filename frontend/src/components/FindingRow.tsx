// Single compact security finding row used by the findings queue.
import { fmtDate } from '../api';
import { Icon } from '../icons';
import type { SecurityRiskQueueItem } from '../securityTypes';
import { SeverityBadge, StatusBadge } from './RiskBadge';

function bandTone(item: SecurityRiskQueueItem): string {
  const band = (item.risk?.band || 'unscored').toLowerCase();
  return band === 'critical' || band === 'high' || band === 'medium' || band === 'low' ? band : 'unscored';
}

/** One ledger row: the stored score on the left and the readable finding on the right. */
export function FindingRow({
  item,
  onOpen,
  registerRef,
  showAsset = true,
}: {
  item: SecurityRiskQueueItem;
  onOpen: (reference: string) => void;
  registerRef?: (reference: string, node: HTMLButtonElement | null) => void;
  showAsset?: boolean;
}) {
  const tone = bandTone(item);
  const score = typeof item.risk?.score === 'number' && Number.isFinite(item.risk.score) ? item.risk.score : null;
  const flags = item.risk_flags;
  const missing = flags?.missing_inputs || [];
  return (
    <li>
      <button
        type="button"
        className="finding-row"
        ref={(node) => registerRef?.(item.external_id, node)}
        onClick={() => onOpen(item.external_id)}
      >
        <span className="sr-only">Open finding </span>
        <span className={`finding-risk is-${tone}`}>
          <span className="finding-score">{score === null ? '—' : score.toFixed(1)}</span>
          <span className="finding-band">{tone === 'unscored' ? 'unscored' : tone}</span>
        </span>

        <span className="finding-main">
          <span className="finding-top">
            <b className="mono">{item.external_id}</b>
            {item.title && <span className="finding-title">{item.title}</span>}
          </span>
          <span className="finding-meta">
            {showAsset && <span>{item.asset_name}</span>}
            {item.cve_id && <span className="mono">{item.cve_id}</span>}
            {item.last_seen && <span>Last seen {fmtDate(item.last_seen)}</span>}
          </span>
          {(flags?.top_driver || flags?.cvss_estimated || missing.length > 0 || item.stale) && (
            <span className="finding-flags">
              {flags?.top_driver && <span className="finding-driver">Driven by {flags.top_driver}</span>}
              {flags?.cvss_estimated && <span className="tag tag-warn">Estimated CVSS</span>}
              {missing.length > 0 && <span className="tag tag-warn">Input gap</span>}
              {item.stale && <span className="tag tag-warn">Stale</span>}
            </span>
          )}
        </span>

        <span className="finding-side">
          <SeverityBadge severity={item.scanner_severity} />
          <StatusBadge status={item.status} />
          <Icon name="Chevron" size={16} className="finding-chevron" />
        </span>
      </button>
    </li>
  );
}
