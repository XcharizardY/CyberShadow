// Reusable lists for findings, scans, assets, and citations attached to answers.
import { fmtDate } from '../api';
import { Icon } from '../icons';
import { safeUrl } from '../securityFormat';
import type { SecurityAdvisory, SecurityPatch } from '../securityTypes';
import { SeverityBadge } from './RiskBadge';

export function PatchBlock({ patches }: { patches: SecurityPatch[] }) {
  return (
    <div className="finding-evidence-block">
      <h3 className="eyebrow-label">Patches · {patches.length}</h3>
      {patches.length === 0 ? (
        <p className="security-note">No patch is linked to this vulnerability.</p>
      ) : (
        <ul className="evidence-list">
          {patches.map((patch) => {
            const link = safeUrl(patch.url);
            return (
              <li key={patch.id}>
                <div className="evidence-list-head">
                  <b className="mono">{patch.patch_id}</b>
                  {patch.version && <span className="tag tag-muted">v{patch.version}</span>}
                </div>
                <p>{patch.title || 'Patch'}</p>
                <small className="muted">
                  {[patch.vendor, patch.release_date ? `released ${fmtDate(patch.release_date)}` : null]
                    .filter(Boolean)
                    .join(' · ') || 'No vendor metadata'}
                </small>
                {link && (
                  <a className="sec-citation-link" href={link} target="_blank" rel="noopener noreferrer">
                    Open patch <Icon name="Globe" size={12} />
                  </a>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

export function AdvisoryBlock({ advisories }: { advisories: SecurityAdvisory[] }) {
  return (
    <div className="finding-evidence-block">
      <h3 className="eyebrow-label">Advisories · {advisories.length}</h3>
      {advisories.length === 0 ? (
        <p className="security-note">No advisory is linked to this vulnerability.</p>
      ) : (
        <ul className="evidence-list">
          {advisories.map((advisory) => {
            const link = safeUrl(advisory.url);
            return (
              <li key={advisory.id}>
                <div className="evidence-list-head">
                  <b className="mono">{advisory.advisory_id}</b>
                  <SeverityBadge severity={advisory.severity} />
                </div>
                <p>{advisory.title || 'Advisory'}</p>
                <small className="muted">
                  {[advisory.vendor, advisory.published_at ? `published ${fmtDate(advisory.published_at)}` : null]
                    .filter(Boolean)
                    .join(' · ') || 'No vendor metadata'}
                </small>
                {link && (
                  <a className="sec-citation-link" href={link} target="_blank" rel="noopener noreferrer">
                    Open advisory <Icon name="Globe" size={12} />
                  </a>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
