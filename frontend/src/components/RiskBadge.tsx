// Compact presentation of the server-computed security risk level.
import type { SecurityRisk } from '../securityTypes';

const RISK_BANDS = new Set(['critical', 'high', 'medium', 'low']);
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'unknown']);
const OPEN_STATUS = new Set(['open', 'triaged']);
const CLOSED_STATUS = new Set(['remediated', 'closed', 'false_positive']);

function riskBand(value: string | undefined) {
  const band = (value || '').toLowerCase();
  return RISK_BANDS.has(band) ? band : 'unscored';
}

function severityValue(value: string | undefined) {
  const severity = (value || '').toLowerCase();
  return SEVERITIES.has(severity) ? severity : 'unknown';
}

export function RiskBadge({ risk }: { risk?: SecurityRisk | null }) {
  if (!risk || typeof risk.score !== 'number' || !Number.isFinite(risk.score)) {
    return (
      <span className="sec-badge sec-risk-unscored" title="No risk score has been computed for this finding yet">
        Unscored
      </span>
    );
  }
  const band = riskBand(risk.band);
  return (
    <span className={`sec-badge sec-risk-${band}`} title={`risk-v1 score ${risk.score.toFixed(1)} (${band})`}>
      <span className="sr-only">Risk score </span>
      {band === 'unscored' ? 'Risk' : band} · {risk.score.toFixed(1)}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity?: string | null }) {
  const value = severityValue(severity || undefined);
  return (
    <span className={`sec-badge sec-sev-${value}`}>
      <span className="sr-only">Severity </span>
      {value === 'unknown' ? 'Unknown severity' : value}
    </span>
  );
}

export function StatusBadge({ status }: { status?: string | null }) {
  if (!status) return null;
  const value = status.toLowerCase();
  const tone = OPEN_STATUS.has(value) ? 'open' : CLOSED_STATUS.has(value) ? 'closed' : value === 'accepted_risk' ? 'accepted' : 'other';
  return (
    <span className={`sec-badge sec-status-${tone}`}>
      <span className="sr-only">Status </span>
      {status.replace(/_/g, ' ')}
    </span>
  );
}
