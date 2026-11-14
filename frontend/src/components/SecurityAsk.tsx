// Security-specific question form and structured answer display.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import {
  askSecurity,
  fmtDate,
  isComposing,
  securityFindings,
  securityScans,
  securityVulnerabilities,
  submitSecurityFeedback,
  type ViewerTarget,
} from '../api';
import { Icon } from '../icons';
import { Answer } from '../markdown';
import type {
  SecurityAdvisory,
  SecurityAskResponse,
  SecurityAsset,
  SecurityCitation,
  SecurityFeedbackRating,
  SecurityFeedbackReason,
  SecurityFinding,
  SecurityMode,
  SecurityPatch,
  SecurityScan,
  SecurityScanEvidence,
  SecurityStructured,
  SecurityStatus,
  SecurityToolCall,
  SecurityVulnerability,
} from '../securityTypes';
import { when } from '../securityFormat';
import { RiskBadge, SeverityBadge, StatusBadge } from './RiskBadge';

const MODES: { value: SecurityMode; label: string; hint: string }[] = [
  { value: 'auto', label: 'Auto', hint: 'Plan authorized structured lookups, then add narrative evidence when the question asks for it.' },
  { value: 'lookup', label: 'Lookup', hint: 'Use structured assets, findings, CVEs and patches only.' },
  { value: 'narrative', label: 'Narrative', hint: 'Use advisory, playbook and runbook documents only.' },
  { value: 'summary', label: 'Summary', hint: 'Summarize one finished scan: readable findings, current risk bands and next steps.' },
];

const BANDS = ['critical', 'high', 'medium', 'low', 'unscored'] as const;

const FEEDBACK_RATINGS: { value: SecurityFeedbackRating; label: string }[] = [
  { value: 'useful', label: 'Useful' },
  { value: 'not_useful', label: 'Not useful' },
  { value: 'incorrect', label: 'Incorrect' },
  { value: 'unsafe', label: 'Unsafe' },
];

const FEEDBACK_REASONS: { value: SecurityFeedbackReason; label: string }[] = [
  { value: 'wrong_fact', label: 'A fact was wrong' },
  { value: 'missing_source', label: 'A source was missing' },
  { value: 'stale_data', label: 'The data looked stale' },
  { value: 'access_issue', label: 'It showed something I should not see' },
  { value: 'other', label: 'Something else' },
];

const TOOL_LABELS: Record<string, string> = {
  lookup_cve: 'CVE lookup',
  get_asset: 'Asset lookup',
  list_findings: 'Finding search',
  list_affected_assets: 'Affected assets',
  find_patch: 'Patch lookup',
  get_risk_queue: 'Risk queue',
  search_security_documents: 'Security document search',
  get_scan_summary: 'Scan summary',
};

const INTENT_LABELS: Record<string, string> = {
  lookup: 'Vulnerability lookup',
  affected_assets: 'Asset impact',
  patch: 'Patch lookup',
  risk: 'Risk explanation',
  findings: 'Finding search',
  asset: 'Asset lookup',
  mixed: 'Structured and narrative',
  narrative: 'Narrative answer',
  summary: 'Scan summary',
};

const COUNT_LABELS: Record<string, string> = {
  affected_asset_count: 'Readable affected assets',
  affected_assets_readable_count: 'Readable affected assets',
  readable_findings_count: 'Readable findings',
  stale_active_findings: 'Stale active findings',
  findings_total_visible: 'Findings matched',
};

const WITHHELD: Record<string, { title: string; body: string; tone: 'info' | 'warn' }> = {
  unsupported_fact: {
    title: 'Draft withheld',
    body: 'The drafted answer named a value that is not present in the authorized evidence, so the answer was withheld. The evidence the assistant collected is shown below.',
    tone: 'warn',
  },
  no_evidence: {
    title: 'No authorized evidence',
    body: 'No readable asset, finding, advisory or security document matched this question. Nothing outside your access was searched or counted.',
    tone: 'info',
  },
  access_filtered: {
    title: 'Filtered by access',
    body: 'Records outside your readable scope were excluded before retrieval. This answer covers only data your account may read.',
    tone: 'info',
  },
  model_unavailable: {
    title: 'Answer model unavailable',
    body: 'The answer could not be generated, so no narrative was produced. The authorized evidence collected for this question is shown below.',
    tone: 'warn',
  },
};

function safeUrl(value?: string | null): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.toString() : null;
  } catch {
    return null;
  }
}

function citationKey(citation: SecurityCitation): string {
  switch (citation.kind) {
    case 'vulnerability':
      return `vulnerability-${citation.id}`;
    case 'patch':
      return `patch-${citation.id}`;
    case 'advisory':
      return `advisory-${citation.id}`;
    case 'asset':
      return `asset-${citation.id}`;
    case 'finding':
      return `finding-${citation.id}`;
    case 'scan':
      return `scan-${citation.id}`;
    case 'document':
      return `document-${citation.document_id}-${citation.chunk_id}`;
  }
}

function citationTitle(citation: SecurityCitation): string {
  switch (citation.kind) {
    case 'vulnerability':
      return citation.canonical_id;
    case 'patch':
      return citation.patch_id;
    case 'advisory':
      return citation.advisory_id || citation.title || 'Advisory';
    case 'asset':
      return citation.name;
    case 'finding':
      return citation.external_id;
    case 'scan':
      return citation.connector ? `${citation.connector} · scan ${citation.id}` : `Scan ${citation.id}`;
    case 'document':
      return citation.filename;
  }
}

function citationText(citation: SecurityCitation): string {
  const title = citationTitle(citation);
  switch (citation.kind) {
    case 'vulnerability':
      return `${title} (vulnerability${citation.severity ? `, ${citation.severity}` : ''})`;
    case 'patch':
      return `${title} (patch${citation.version ? `, version ${citation.version}` : ''})`;
    case 'advisory':
      return `${title} (advisory${citation.severity ? `, ${citation.severity}` : ''})`;
    case 'asset':
      return `${title} (asset${citation.criticality ? `, ${citation.criticality}` : ''})`;
    case 'finding':
      return `${title} (finding${citation.asset_name ? ` on ${citation.asset_name}` : ''})`;
    case 'scan':
      return `${title} (scan${citation.finished_at ? `, finished ${fmtDate(citation.finished_at)}` : ''})`;
    case 'document':
      return `${title} (security document${citation.excerpt ? `: ${citation.excerpt.slice(0, 220)}` : ''})`;
  }
}

function formatElapsed(ms: number | null): string {
  if (ms === null) return '';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

function CitationRow({
  citation,
  index,
  onOpenDoc,
}: {
  citation: SecurityCitation;
  index: number;
  onOpenDoc: (target: ViewerTarget) => void;
}) {
  const link =
    citation.kind === 'vulnerability'
      ? safeUrl(citation.source_url)
      : citation.kind === 'patch' || citation.kind === 'advisory'
        ? safeUrl(citation.url)
        : null;

  if (citation.kind === 'document') {
    return (
      <button
        type="button"
        className="source"
        title="Open this document"
        onClick={() =>
          onOpenDoc({ id: citation.document_id, filename: citation.filename, excerpt: citation.excerpt })
        }
      >
        <span className="source-num">{index}</span>
        <span className="source-body">
          <span className="source-head">
            <b>{citation.filename}</b>
            <Icon name="Chevron" size={14} />
          </span>
          {citation.excerpt && <span className="source-excerpt">{citation.excerpt}</span>}
          <span className="source-meta">
            <span className="sec-citation-kind">{citation.security_kind || 'document'}</span>
            {citation.lifecycle === 'superseded' && <span className="tag tag-warn">Superseded</span>}
          </span>
        </span>
      </button>
    );
  }

  return (
    <div className="source sec-citation">
      <span className="source-num">{index}</span>
      <span className="source-body">
        <span className="source-head">
          <b>{citationTitle(citation)}</b>
          <span className="sec-citation-kind">{citation.kind}</span>
        </span>
        <span className="source-meta">
          {citation.kind === 'vulnerability' && <SeverityBadge severity={citation.severity} />}
          {citation.kind === 'patch' && citation.version && <span>Version {citation.version}</span>}
          {citation.kind === 'advisory' && (
            <>
              <SeverityBadge severity={citation.severity} />
              {citation.title && <span>{citation.title}</span>}
            </>
          )}
          {citation.kind === 'asset' && (
            <>
              {citation.asset_key && <span className="mono">{citation.asset_key}</span>}
              {citation.criticality && <span>Criticality: {citation.criticality}</span>}
            </>
          )}
          {citation.kind === 'finding' && citation.asset_name && <span>Asset: {citation.asset_name}</span>}
          {citation.kind === 'scan' && (
            <>
              {citation.connector && <span>{citation.connector}</span>}
              {citation.finished_at && <span>Finished {when(citation.finished_at)}</span>}
              <span className={'tag ' + (citation.status === 'completed' ? 'tag-ok' : 'tag-warn')}>
                {citation.status}
              </span>
            </>
          )}
        </span>
        {link && (
          <a className="sec-citation-link" href={link} target="_blank" rel="noopener noreferrer">
            Open source <Icon name="Globe" size={12} />
          </a>
        )}
      </span>
    </div>
  );
}

function FindingCard({ row }: { row: SecurityFinding }) {
  return (
    <article className="sec-record">
      <header className="sec-record-head">
        <b className="mono">{row.external_id}</b>
        <SeverityBadge severity={row.scanner_severity} />
        <StatusBadge status={row.status} />
        {row.stale && <span className="tag tag-warn">Stale</span>}
      </header>
      {row.title && <p className="sec-record-title">{row.title}</p>}
      <dl className="sec-facts">
        {row.asset_name && (
          <div>
            <dt>Asset</dt>
            <dd>{row.asset_name}</dd>
          </div>
        )}
        {row.cve_id && (
          <div>
            <dt>CVE</dt>
            <dd className="mono">{row.cve_id}</dd>
          </div>
        )}
        {row.last_seen && (
          <div>
            <dt>Last seen</dt>
            <dd>{fmtDate(row.last_seen)}</dd>
          </div>
        )}
        <div>
          <dt>Risk</dt>
          <dd>
            <RiskBadge risk={row.risk} />
          </dd>
        </div>
      </dl>
    </article>
  );
}

function AssetCard({ row }: { row: SecurityAsset }) {
  return (
    <article className="sec-record">
      <header className="sec-record-head">
        <b>{row.name}</b>
        {row.criticality && <span className="tag tag-muted">{row.criticality} criticality</span>}
        {row.environment && <span className="tag tag-muted">{row.environment}</span>}
      </header>
      {row.asset_key && <p className="sec-record-title mono">{row.asset_key}</p>}
      <dl className="sec-facts">
        {row.kind && (
          <div>
            <dt>Kind</dt>
            <dd>{row.kind.replace(/_/g, ' ')}</dd>
          </div>
        )}
        {row.exposure && (
          <div>
            <dt>Exposure</dt>
            <dd>{row.exposure.replace(/_/g, ' ')}</dd>
          </div>
        )}
        {typeof row.readable_findings_count === 'number' && (
          <div>
            <dt>Findings</dt>
            <dd>
              {row.readable_findings_count}
              {typeof row.stale_active_findings === 'number' && row.stale_active_findings > 0
                ? ` (${row.stale_active_findings} stale)`
                : ''}
            </dd>
          </div>
        )}
        {typeof row.active_findings === 'number' && (
          <div>
            <dt>Active findings</dt>
            <dd>{row.active_findings}</dd>
          </div>
        )}
        {row.highest_risk && (
          <div>
            <dt>Highest stored risk</dt>
            <dd>
              <RiskBadge risk={row.highest_risk} />
            </dd>
          </div>
        )}
        {row.last_seen && (
          <div>
            <dt>Last seen</dt>
            <dd>{fmtDate(row.last_seen)}</dd>
          </div>
        )}
      </dl>
      {row.identifiers && row.identifiers.length > 0 && (
        <p className="sec-identifiers">
          {row.identifiers.slice(0, 4).map((identifier) => (
            <span key={identifier.value} className="tag tag-muted">
              {identifier.kind ? `${identifier.kind}: ` : ''}
              {identifier.value}
            </span>
          ))}
        </p>
      )}
    </article>
  );
}

function VulnerabilityCard({ row }: { row: SecurityVulnerability }) {
  const link = safeUrl(row.source_url);
  return (
    <article className="sec-record">
      <header className="sec-record-head">
        <b className="mono">{row.canonical_id}</b>
        <SeverityBadge severity={row.severity} />
        {row.kev && <span className="tag tag-bad">KEV</span>}
      </header>
      {row.title && <p className="sec-record-title">{row.title}</p>}
      {row.description && <p className="sec-record-desc">{row.description}</p>}
      <dl className="sec-facts">
        {typeof row.cvss_score === 'number' && (
          <div>
            <dt>CVSS</dt>
            <dd>
              {row.cvss_score.toFixed(1)}
              {row.cvss_version ? ` (${row.cvss_version})` : ''}
            </dd>
          </div>
        )}
        {typeof row.epss_score === 'number' && (
          <div>
            <dt>EPSS</dt>
            <dd>{(row.epss_score * 100).toFixed(1)}%</dd>
          </div>
        )}
        {row.published_at && (
          <div>
            <dt>Published</dt>
            <dd>{fmtDate(row.published_at)}</dd>
          </div>
        )}
      </dl>
      {link && (
        <a className="sec-citation-link" href={link} target="_blank" rel="noopener noreferrer">
          Open source <Icon name="Globe" size={12} />
        </a>
      )}
    </article>
  );
}

function PatchCard({ row }: { row: SecurityPatch }) {
  const link = safeUrl(row.url);
  return (
    <article className="sec-record">
      <header className="sec-record-head">
        <b className="mono">{row.patch_id}</b>
        {row.version && <span className="tag tag-muted">v{row.version}</span>}
      </header>
      {row.title && <p className="sec-record-title">{row.title}</p>}
      <dl className="sec-facts">
        {row.vendor && (
          <div>
            <dt>Vendor</dt>
            <dd>{row.vendor}</dd>
          </div>
        )}
        {row.release_date && (
          <div>
            <dt>Released</dt>
            <dd>{fmtDate(row.release_date)}</dd>
          </div>
        )}
      </dl>
      {link && (
        <a className="sec-citation-link" href={link} target="_blank" rel="noopener noreferrer">
          Open source <Icon name="Globe" size={12} />
        </a>
      )}
    </article>
  );
}

function AdvisoryCard({ row }: { row: SecurityAdvisory }) {
  const link = safeUrl(row.url);
  return (
    <article className="sec-record">
      <header className="sec-record-head">
        <b className="mono">{row.advisory_id}</b>
        <SeverityBadge severity={row.severity} />
      </header>
      {row.title && <p className="sec-record-title">{row.title}</p>}
      <dl className="sec-facts">
        {row.vendor && (
          <div>
            <dt>Vendor</dt>
            <dd>{row.vendor}</dd>
          </div>
        )}
        {row.published_at && (
          <div>
            <dt>Published</dt>
            <dd>{fmtDate(row.published_at)}</dd>
          </div>
        )}
      </dl>
      {link && (
        <a className="sec-citation-link" href={link} target="_blank" rel="noopener noreferrer">
          Open source <Icon name="Globe" size={12} />
        </a>
      )}
    </article>
  );
}

function RecordGroup({ title, count, children }: { title: string; count: number; children: ReactNode }) {
  return (
    <div className="security-group">
      <div className="security-group-head">
        <h4>{title}</h4>
        <span className="muted small">{count} shown</span>
      </div>
      {children}
    </div>
  );
}

function ScanCard({ scan }: { scan: SecurityScanEvidence }) {
  const counts = scan.counts || {};
  const risk = scan.risk || {};
  const bands = risk.band_counts;
  const observed = counts.observations_available !== false;
  const scores = typeof risk.scored === 'number' ? risk.scored : 0;
  const unscored = typeof risk.unscored === 'number' ? risk.unscored : 0;
  return (
    <article className="sec-record scan-card">
      <header className="sec-record-head">
        <b>Scan {scan.id}</b>
        <span className="tag tag-muted">{scan.connector || 'Unknown connector'}</span>
        <span className={'tag ' + (scan.status === 'completed' ? 'tag-ok' : 'tag-warn')}>{scan.status}</span>
      </header>
      <p className="sec-record-title">
        {scan.finished_at ? `Finished ${when(scan.finished_at)}` : 'Finish time unavailable'}
        {!observed ? ' · no observations stored' : ''}
      </p>

      {observed ? (
        <>
          <div className="security-counts scan-counts">
            {typeof counts.findings === 'number' && (
              <div className="security-count">
                <b>{counts.findings}</b>
                <span>Readable findings</span>
              </div>
            )}
            {typeof counts.assets === 'number' && (
              <div className="security-count">
                <b>{counts.assets}</b>
                <span>Readable assets</span>
              </div>
            )}
            {typeof counts.active_findings === 'number' && (
              <div className="security-count">
                <b>{counts.active_findings}</b>
                <span>Active findings</span>
              </div>
            )}
            {typeof counts.cves === 'number' && (
              <div className="security-count">
                <b>{counts.cves}</b>
                <span>CVEs</span>
              </div>
            )}
            {typeof counts.stale_active_findings === 'number' && (
              <div className="security-count">
                <b>{counts.stale_active_findings}</b>
                <span>Stale active</span>
              </div>
            )}
          </div>

          <div
            className="risk-band-strip scan-band-strip"
            role="group"
            aria-label="Active findings in this scan by current risk band"
          >
            {BANDS.map((band) => (
              <div className={`risk-band-tile is-${band}`} key={band}>
                <span className="risk-band-count">
                  {bands && typeof bands[band] === 'number' ? bands[band] : '–'}
                </span>
                <span className="risk-band-name">{band}</span>
              </div>
            ))}
          </div>
          <p className="security-note findings-count-note">
            {scores} active finding{scores === 1 ? '' : 's'} scored
            {unscored > 0 ? `, ${unscored} unscored` : ''}. Risk is the stored score as of{' '}
            {risk.risk_as_of ? when(risk.risk_as_of) : 'now'}, not scan time.
          </p>
        </>
      ) : (
        <p className="security-note">
          This run stored no observations, so there is nothing to summarize. The import may have been a dry run or may
          have failed before records were committed.
        </p>
      )}

      {scan.next_steps && scan.next_steps.length > 0 && (
        <div className="scan-next-steps">
          <h4 className="eyebrow-label">Next steps</h4>
          <ol>
            {scan.next_steps.map((step, index) => (
              <li key={`${index}-${step}`}>{step}</li>
            ))}
          </ol>
        </div>
      )}
    </article>
  );
}

function StructuredResults({ structured }: { structured: SecurityStructured }) {
  const findings = structured.findings || [];
  const assets = structured.assets || [];
  const vulnerabilities = structured.vulnerabilities || [];
  const patches = structured.patches || [];
  const advisories = structured.advisories || [];
  const scans = structured.scans || [];
  const ambiguous = structured.ambiguous_assets || [];
  const notFound = structured.not_found || [];

  const seenLabels = new Set<string>();
  const counts = Object.entries(structured.counts || {})
    .filter(([key, value]) => typeof value === 'number' && Number.isFinite(value) && !key.endsWith('_next_offset'))
    .map(([key, value]) => ({ key, value: value as number, label: COUNT_LABELS[key] || key.replace(/_/g, ' ') }))
    .filter(({ label }) => {
      if (seenLabels.has(label)) return false;
      seenLabels.add(label);
      return true;
    });

  const hasRecords =
    findings.length + assets.length + vulnerabilities.length + patches.length + advisories.length + scans.length > 0;
  if (!hasRecords && counts.length === 0 && ambiguous.length === 0 && notFound.length === 0) return null;

  const records = (items: ReactNode[]) => (items.length ? <div className="security-records">{items}</div> : null);

  return (
    <section className="security-structured" aria-label="Structured results">
      <h3 className="eyebrow-label">Structured results</h3>

      {scans.length > 0 && (
        <RecordGroup title="Scan summary" count={scans.length}>
          {records(scans.map((scan) => <ScanCard key={scan.id} scan={scan} />))}
        </RecordGroup>
      )}

      {counts.length > 0 && (
        <div className="security-counts">
          {counts.map((count) => (
            <div className="security-count" key={count.key}>
              <b>{count.value}</b>
              <span>{count.label}</span>
            </div>
          ))}
        </div>
      )}

      {findings.length > 0 && (
        <RecordGroup
          title={scans.length > 0 ? 'Top active findings by stored risk' : 'Readable findings'}
          count={findings.length}
        >
          {records(findings.map((row) => <FindingCard key={row.id} row={row} />))}
        </RecordGroup>
      )}

      {assets.length > 0 && (
        <RecordGroup
          title={scans.length > 0 ? 'Top active assets by stored risk' : 'Readable assets'}
          count={assets.length}
        >
          {records(assets.map((row) => <AssetCard key={row.id} row={row} />))}
        </RecordGroup>
      )}

      {vulnerabilities.length > 0 && (
        <RecordGroup title="Vulnerabilities" count={vulnerabilities.length}>
          {records(vulnerabilities.map((row) => <VulnerabilityCard key={row.id} row={row} />))}
        </RecordGroup>
      )}

      {patches.length > 0 && (
        <RecordGroup title="Patches" count={patches.length}>
          {records(patches.map((row) => <PatchCard key={row.id} row={row} />))}
        </RecordGroup>
      )}

      {advisories.length > 0 && (
        <RecordGroup title="Advisories" count={advisories.length}>
          {records(advisories.map((row) => <AdvisoryCard key={row.id} row={row} />))}
        </RecordGroup>
      )}

      {ambiguous.length > 0 && (
        <p className="security-note">
          Several readable assets match:{' '}
          <b>{ambiguous.map((row) => row.name).join(', ')}</b>. Ask again with the asset key or hostname to narrow it
          down.
        </p>
      )}

      {notFound.length > 0 && (
        <div className="security-group">
          <h4>Not found</h4>
          <ul className="security-not-found">
            {notFound.map((row) => (
              <li key={`${row.kind}-${row.id}`}>
                <Icon name="Lock" size={13} />
                <span>
                  No readable {row.kind} record for <span className="mono">{row.id}</span>.
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {structured.affected_assets_complete === false && (
        <p className="security-note">
          Counts cover only records your account can read. Records outside your scope are not included or counted.
        </p>
      )}
    </section>
  );
}

function ToolLedger({ calls }: { calls: SecurityToolCall[] }) {
  if (!calls.length) return null;
  return (
    <section className="security-tools-wrap" aria-label="Tool calls">
      <h3 className="eyebrow-label">Tool calls · {calls.length}</h3>
      <ol className="security-tools">
        {calls.map((call, index) => (
          <li key={`${call.tool}-${index}`} className={call.ok ? 'is-ok' : 'is-bad'}>
            <span className="security-tool-name">{TOOL_LABELS[call.tool] || call.tool.replace(/_/g, ' ')}</span>
            <span className="security-tool-summary">{call.summary}</span>
            <span className={'security-tool-outcome tag ' + (call.ok ? 'tag-ok' : 'tag-bad')}>
              {call.ok ? 'ok' : 'failed'}
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}

function WithheldNotice({ reason }: { reason: string }) {
  const copy = WITHHELD[reason] || {
    title: 'Answer withheld',
    body: 'The answer was withheld. The authorized evidence collected for this question is shown below.',
    tone: 'warn' as const,
  };
  return (
    <div className={`security-withheld is-${copy.tone}`} role="status">
      <Icon name={copy.tone === 'warn' ? 'Lock' : 'Shield'} size={19} />
      <div>
        <h3>{copy.title}</h3>
        <p>{copy.body}</p>
      </div>
    </div>
  );
}

function ScopeRail({
  status,
  refreshing,
  onRefresh,
}: {
  status: SecurityStatus;
  refreshing: boolean;
  onRefresh: () => void;
}) {
  const statuses = Object.entries(status.findings || {}).filter(([, count]) => count > 0);
  return (
    <aside className="ask-rail security-rail" aria-label="Security question context">
      <section className="rail-card spotlight">
        <div className="rail-head">
          <h3>Scope &amp; freshness</h3>
          <button type="button" className="text-btn" onClick={onRefresh} disabled={refreshing}>
            {refreshing ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
        <dl className="security-status-list">
          <div>
            <dt>Readable assets</dt>
            <dd>{status.assets}</dd>
          </div>
          <div>
            <dt>Security documents</dt>
            <dd>{status.documents}</dd>
          </div>
          <div>
            <dt>Findings</dt>
            <dd>{status.findings_total}</dd>
          </div>
          <div>
            <dt>Stale active</dt>
            <dd className={status.stale_active_findings > 0 ? 'is-warn' : undefined}>{status.stale_active_findings}</dd>
          </div>
        </dl>
        {statuses.length > 0 && (
          <p className="security-status-tags">
            {statuses.map(([name, count]) => (
              <span className="tag tag-muted" key={name}>
                {name.replace(/_/g, ' ')} {count}
              </span>
            ))}
          </p>
        )}
        <p className="rail-note">
          {status.latest_import_at ? `Last import ${fmtDate(status.latest_import_at)}. ` : 'No import timestamp yet. '}
          A finding is stale after {status.freshness_days} days without an observation.
        </p>
        <p className="rail-note">Counts cover only records your account can read.</p>
      </section>

      <section className="rail-card spotlight">
        <h3>How answers work</h3>
        <ol className="rail-steps">
          <li>
            <span>1</span>Plan bounded, read-only lookups from the question.
          </li>
          <li>
            <span>2</span>Filter assets and findings before retrieval; restricted records behave like absent ones.
          </li>
          <li>
            <span>3</span>Build citations on the server. A draft that names an unsupported value is withheld.
          </li>
        </ol>
      </section>

      <section className="rail-card spotlight">
        <h3>Read-only</h3>
        <p className="rail-note">
          <span className="dot dot-ok" />
          The security assistant can read records and documents, but cannot change a finding, approve remediation or
          export data.
        </p>
        <p className="rail-note">
          <span className="dot dot-ok" />
          Questions, answers and evidence are never written to the audit log; only the tool name and outcome are.
        </p>
      </section>
    </aside>
  );
}

function AnswerFeedback({ answerId }: { answerId: string | null }) {
  const [rating, setRating] = useState<SecurityFeedbackRating | null>(null);
  const [reason, setReason] = useState<SecurityFeedbackReason | ''>('');
  const [comment, setComment] = useState('');
  const [sending, setSending] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState('');

  if (!answerId) return null;

  const submit = async () => {
    if (!rating || sending || sent) return;
    setSending(true);
    setError('');
    try {
      await submitSecurityFeedback({
        answer_id: answerId,
        rating,
        reason: rating === 'useful' ? null : reason || null,
        comment: comment.trim() || null,
      });
      setSent(true);
    } catch (caught: any) {
      setError(caught?.message || 'Feedback could not be recorded.');
    } finally {
      setSending(false);
    }
  };

  return (
    <section className="security-feedback" aria-label="Answer feedback">
      <div className="security-feedback-head">
        <h3 className="eyebrow-label">Was this answer useful?</h3>
        <p>Comments are encrypted and visible only to security reviewers.</p>
      </div>
      {sent ? (
        <p className="security-feedback-thanks" role="status">
          <Icon name="Check" size={14} />
          Thank you — your feedback was recorded.
        </p>
      ) : (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            submit();
          }}
        >
          <div className="security-feedback-ratings" role="group" aria-label="Rate this answer">
            {FEEDBACK_RATINGS.map((option) => (
              <button
                key={option.value}
                type="button"
                className="feedback-rating"
                aria-pressed={rating === option.value}
                onClick={() => setRating(option.value)}
              >
                {option.label}
              </button>
            ))}
          </div>
          {rating && (
            <div className="security-feedback-detail">
              {rating !== 'useful' && (
                <label className="feedback-field">
                  <span>
                    What went wrong? <small>Optional</small>
                  </span>
                  <select
                    value={reason}
                    onChange={(event) => setReason(event.target.value as SecurityFeedbackReason | '')}
                  >
                    <option value="">Choose a reason</option>
                    {FEEDBACK_REASONS.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <label className="feedback-field">
                <span>
                  Comment <small>Optional · 2,000 characters</small>
                </span>
                <textarea
                  value={comment}
                  maxLength={2000}
                  rows={2}
                  placeholder="What should the reviewer know?"
                  onChange={(event) => setComment(event.target.value)}
                />
              </label>
              <div className="security-feedback-actions">
                <span className="feedback-count">{comment.length} / 2000</span>
                <button type="submit" className="btn btn-primary btn-sm" disabled={sending}>
                  {sending ? 'Sending…' : 'Send feedback'}
                </button>
              </div>
            </div>
          )}
          {error && (
            <p className="alert alert-error" role="alert">
              {error}
            </p>
          )}
        </form>
      )}
    </section>
  );
}

function SecurityAnswerCard({
  answer,
  question,
  elapsed,
  copied,
  onCopy,
  onReset,
  onOpenDoc,
}: {
  answer: SecurityAskResponse;
  question: string;
  elapsed: number | null;
  copied: boolean;
  onCopy: () => void;
  onReset: () => void;
  onOpenDoc: (target: ViewerTarget) => void;
}) {
  const intent = INTENT_LABELS[answer.intent] || answer.intent.replace(/_/g, ' ');
  return (
    <article className="answer-card spotlight security-answer" aria-live="polite">
      <header className="answer-head">
        <div className="answer-meta">
          <span className="sec-badge sec-intent">{intent}</span>
          {answer.withheld_reason && <span className="sec-badge sec-withheld-badge">Withheld</span>}
          <small className="mono muted">
            {answer.generation_mode === 'server:scan-summary'
              ? 'Server-composed'
              : answer.generation_mode || 'No model'}
            {elapsed !== null && answer.generation_mode !== 'server:scan-summary'
              ? ` · ${formatElapsed(elapsed)}`
              : ''}
          </small>
        </div>
        <div className="answer-actions">
          <button type="button" className="btn btn-ghost btn-sm" onClick={onCopy}>
            <Icon name={copied ? 'Check' : 'Copy'} size={14} />
            {copied ? 'Copied' : 'Copy'}
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onReset}>
            <Icon name="Plus" size={14} />
            New question
          </button>
        </div>
      </header>

      <h2 className="answer-question">{question}</h2>

      {answer.withheld_reason && <WithheldNotice reason={answer.withheld_reason} />}
      {answer.answer && !answer.withheld_reason && <Answer text={answer.answer} />}

      {answer.citations.length > 0 && (
        <section className="sources security-evidence" aria-label="Sources">
          <h3 className="eyebrow-label">Sources · {answer.citations.length}</h3>
          <ol className="source-list">
            {answer.citations.map((citation, index) => (
              <li key={citationKey(citation)}>
                <CitationRow citation={citation} index={index + 1} onOpenDoc={onOpenDoc} />
              </li>
            ))}
          </ol>
        </section>
      )}

      <StructuredResults structured={answer.structured} />
      <ToolLedger calls={answer.tool_calls} />
      <AnswerFeedback answerId={answer.answer_id} />

      <footer className="security-answer-foot">
        <span>{answer.truncated ? 'Evidence was bounded for this answer' : 'Evidence complete'}</span>
      </footer>
    </article>
  );
}

type Props = {
  status: SecurityStatus;
  onRefreshStatus: () => Promise<void> | void;
  onOpenDoc: (target: ViewerTarget) => void;
};

export function SecurityAsk({ status, onRefreshStatus, onOpenDoc }: Props) {
  const [question, setQuestion] = useState('');
  const [lastQuestion, setLastQuestion] = useState('');
  const [mode, setMode] = useState<SecurityMode>('auto');
  const [limit, setLimit] = useState(10);
  const [answer, setAnswer] = useState<SecurityAskResponse | null>(null);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState('');
  const [elapsed, setElapsed] = useState<number | null>(null);
  const [copied, setCopied] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [scans, setScans] = useState<SecurityScan[]>([]);
  const [scanTotal, setScanTotal] = useState(0);
  const [scanId, setScanId] = useState<number | null>(null);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState('');
  const [scanReload, setScanReload] = useState(0);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    let cancelled = false;
    setScansLoading(true);
    securityScans(12)
      .then((page) => {
        if (cancelled) return;
        setScans(page.scans);
        setScanTotal(page.total_visible);
        setScanId((current) =>
          current !== null && page.scans.some((scan) => scan.id === current)
            ? current
            : page.scans[0]?.id ?? null,
        );
        setScansError('');
      })
      .catch((caught: any) => {
        if (!cancelled) setScansError(caught?.message || 'Finished scans could not be loaded.');
      })
      .finally(() => {
        if (!cancelled) setScansLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanReload]);

  useEffect(() => {
    let cancelled = false;
    const fallback = [
      'Show me the highest-risk readable findings.',
      'What does our security playbook say about patching?',
    ];
    Promise.allSettled([securityVulnerabilities(1), securityFindings(1)]).then(([vulnerabilities, findings]) => {
      if (cancelled) return;
      const vuln = vulnerabilities.status === 'fulfilled' ? vulnerabilities.value.vulnerabilities[0] : undefined;
      const finding = findings.status === 'fulfilled' ? findings.value.findings[0] : undefined;
      const prompts: string[] = [];
      if (vuln) {
        prompts.push(`What is ${vuln.canonical_id}?`);
        prompts.push(`Which assets are affected by ${vuln.canonical_id}?`);
        prompts.push(`What patch fixes ${vuln.canonical_id}?`);
      }
      if (finding) prompts.push(`Why is finding ${finding.external_id} risky?`);
      if (status.documents > 0) prompts.push('What does our security playbook say about patching?');
      setSuggestions(prompts.length ? prompts.slice(0, 5) : fallback);
    });
    return () => {
      cancelled = true;
    };
  }, [status.documents, status.findings_total, status.assets]);

  useEffect(() => () => abortRef.current?.abort(), []);

  const askQuestion = async (text: string) => {
    const clean = text.trim();
    const summary = mode === 'summary';
    const effective = clean || (summary && scanId !== null ? `Summarize scan ${scanId}.` : '');
    if (!effective || asking || (summary && scanId === null)) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setAsking(true);
    setError('');
    setAnswer(null);
    setCopied(false);
    setElapsed(null);
    setLastQuestion(effective);
    const started = performance.now();
    try {
      const result = await askSecurity(
        {
          question: effective,
          mode,
          limit,
          scan_id: summary && scanId !== null ? scanId : undefined,
        },
        controller.signal,
      );
      setAnswer(result);
      setElapsed(Math.round(performance.now() - started));
    } catch (caught: any) {
      if (caught?.name === 'AbortError') return;
      if (caught?.status === 503) {
        setError('The answer model is unavailable right now. Try again when the model is back; no answer was drafted.');
      } else {
        setError(caught?.message || 'The security answer could not be generated.');
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setAsking(false);
      }
    }
  };

  const submit = (event: { preventDefault: () => void }) => {
    event.preventDefault();
    if (mode === 'summary' ? scanId !== null : Boolean(question.trim())) askQuestion(question);
  };

  const reset = () => {
    abortRef.current?.abort();
    setAnswer(null);
    setQuestion('');
    setLastQuestion('');
    setError('');
    setElapsed(null);
    setCopied(false);
  };

  const copyAnswer = () => {
    if (!answer) return;
    const parts: string[] = [];
    if (answer.answer) parts.push(answer.answer.trim());
    if (answer.citations.length) {
      parts.push('Evidence:\n' + answer.citations.map((citation, index) => `${index + 1}. ${citationText(citation)}`).join('\n'));
    }
    if (!parts.length) {
      setError('Nothing to copy yet.');
      return;
    }
    if (!navigator.clipboard) {
      setError('Clipboard unavailable; select the answer text manually.');
      return;
    }
    navigator.clipboard
      .writeText(parts.join('\n\n'))
      .then(() => {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      })
      .catch(() => setError('Clipboard unavailable; select the answer text manually.'));
  };

  const refresh = async () => {
    setRefreshing(true);
    try {
      await onRefreshStatus();
    } catch {
      setError('The security scope could not be refreshed.');
    } finally {
      setRefreshing(false);
    }
  };

  const emptyScope = status.assets === 0 && status.documents === 0 && status.findings_total === 0;

  return (
    <div className="ask-layout security-layout">
      <div className="ask-main">
        <header className="ask-head">
          <div>
            <h2 className="ask-title">Ask about vulnerabilities, findings and patches</h2>
            <p className="ask-lede">
              Answers use only assets, findings and security documents your account can read. Citations are built on the
              server, and a draft that names a value absent from the evidence is withheld.
            </p>
          </div>
          <span className="scope-pill" title="Counts cover only records your account can read">
            <Icon name="Shield" size={13} />
            {status.assets} asset{status.assets === 1 ? '' : 's'} · {status.documents} security doc
            {status.documents === 1 ? '' : 's'}
          </span>
        </header>

        {emptyScope ? (
          <section className="empty-state security-empty" aria-labelledby="security-empty-title">
            <div className="empty-state-top">
              <span className="empty-icon" aria-hidden="true">
                <Icon name="Shield" size={21} />
              </span>
              <div>
                <h2 id="security-empty-title">No security data is in scope</h2>
                <p>
                  Security answers use scanner findings, CVE records and advisory, playbook or runbook documents that
                  your account can read. An administrator can import data and classify security documents.
                </p>
              </div>
            </div>
          </section>
        ) : (
          <>
            <form className="composer security-composer" onSubmit={submit} aria-busy={asking}>
              <Icon name="Search" size={18} className="composer-icon" />
              <textarea
                id="security-ask-input"
                value={question}
                rows={1}
                maxLength={4000}
                onChange={(event) => setQuestion(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' && !event.shiftKey && !isComposing(event)) submit(event);
                }}
                placeholder={
                  mode === 'summary'
                    ? 'Add context for this scan summary (optional)…'
                    : 'Ask about a CVE, asset, finding or remediation step…'
                }
                aria-label={mode === 'summary' ? 'Optional context for the scan summary' : 'Your security question'}
              />
              {question && (
                <button
                  type="button"
                  className="icon-btn composer-reset"
                  onClick={() => setQuestion('')}
                  aria-label="Clear question"
                  title="Clear question"
                >
                  <Icon name="Close" size={14} />
                </button>
              )}
              <div className="composer-actions">
                <span className="composer-hint">
                  <kbd>Enter</kbd> to send
                </span>
                {asking && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => abortRef.current?.abort()}
                  >
                    Stop
                  </button>
                )}
                <button
                  className="btn btn-primary"
                  disabled={asking || (mode === 'summary' ? scanId === null : !question.trim())}
                  aria-label={mode === 'summary' ? 'Summarize the selected scan' : 'Ask the security assistant'}
                >
                  {asking ? 'Working' : mode === 'summary' ? 'Summarize' : 'Ask'}
                  <Icon name={mode === 'summary' ? 'History' : 'Send'} size={16} />
                </button>
              </div>
            </form>

            <div className={'security-controls' + (mode === 'summary' ? ' is-summary' : '')}>
              <div className="segmented" role="group" aria-label="Question mode">
                {MODES.map((item) => (
                  <button
                    key={item.value}
                    type="button"
                    aria-pressed={mode === item.value}
                    title={item.hint}
                    onClick={() => setMode(item.value)}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
              {mode !== 'summary' && (
                <label className="field security-limit">
                  <span>Rows</span>
                  <select value={limit} onChange={(event) => setLimit(Number(event.target.value))}>
                    <option value={5}>5</option>
                    <option value={10}>10</option>
                    <option value={25}>25</option>
                  </select>
                </label>
              )}
              <span className="muted small security-controls-note">
                {MODES.find((item) => item.value === mode)?.hint}
              </span>
            </div>

            {mode === 'summary' && (
              <section className="scan-picker" aria-labelledby="scan-picker-title">
                <div className="scan-picker-head">
                  <div>
                    <h3 id="scan-picker-title" className="eyebrow-label">
                      Finished scans
                    </h3>
                    <p className="security-note">
                      Newest first. The summary reads each finding's current asset, status and stored score; risk is as
                      of now, not scan time.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="text-btn"
                    onClick={() => setScanReload((value) => value + 1)}
                    disabled={scansLoading}
                  >
                    {scansLoading ? 'Loading…' : 'Refresh'}
                  </button>
                </div>

                {scansError ? (
                  <p className="alert alert-error" role="alert">
                    {scansError}
                  </p>
                ) : scansLoading && scans.length === 0 ? (
                  <p className="muted small">
                    <span className="spinner" aria-hidden="true" /> Loading finished scans…
                  </p>
                ) : scans.length === 0 ? (
                  <p className="security-note">
                    No finished scans are readable. An administrator can import scanner data; this list will then offer a
                    summary.
                  </p>
                ) : (
                  <div className="scan-picker-list" role="group" aria-label="Choose a finished scan">
                    {scans.map((scan) => (
                      <button
                        key={scan.id}
                        type="button"
                        className="scan-pick spotlight"
                        aria-pressed={scanId === scan.id}
                        onClick={() => setScanId(scan.id)}
                      >
                        <span className="scan-pick-head">
                          <b>Scan {scan.id}</b>
                          <span className="tag tag-muted">{scan.connector || 'Unknown connector'}</span>
                        </span>
                        <span className="scan-pick-meta">
                          <span>{when(scan.finished_at || scan.started_at)}</span>
                          <span>
                            {scan.observed_findings} finding{scan.observed_findings === 1 ? '' : 's'} ·{' '}
                            {scan.observed_assets} asset{scan.observed_assets === 1 ? '' : 's'}
                          </span>
                        </span>
                        <span className="scan-pick-tags">
                          <span className={'tag ' + (scan.scan_complete ? 'tag-ok' : 'tag-warn')}>
                            {scan.scan_complete ? 'complete' : 'partial'}
                          </span>
                          {!scan.observations_available && <span className="tag tag-muted">no observations</span>}
                          {scan.restricted_findings_excluded && (
                            <span className="tag tag-warn">filtered by access</span>
                          )}
                        </span>
                        <span className="scan-pick-check" aria-hidden="true">
                          <Icon name={scanId === scan.id ? 'Check' : 'Chevron'} size={15} />
                        </span>
                      </button>
                    ))}
                  </div>
                )}
                {scans.length > 0 && (
                  <p className="security-note scan-picker-note">
                    {scans.length === scanTotal
                      ? `${scanTotal} finished scan${scanTotal === 1 ? '' : 's'}`
                      : `Newest ${scans.length} of ${scanTotal} finished scans`}
                    . Select one, then choose Summarize.
                  </p>
                )}
              </section>
            )}

            {error && (
              <p className="alert alert-error" role="alert">
                {error}
              </p>
            )}

            {asking ? (
              <article className="answer-card spotlight security-answer" aria-live="polite" aria-busy="true">
                <p className="stage">
                  <span className="spinner" aria-hidden="true" />
                  {mode === 'summary'
                    ? 'Reading the scan and composing a summary…'
                    : 'Checking authorized records and composing an answer…'}
                </p>
              </article>
            ) : answer ? (
              <SecurityAnswerCard
                key={answer.answer_id ?? 'untraced-answer'}
                answer={answer}
                question={lastQuestion}
                elapsed={elapsed}
                copied={copied}
                onCopy={copyAnswer}
                onReset={reset}
                onOpenDoc={onOpenDoc}
              />
            ) : (
              <>
                {suggestions.length > 0 && mode !== 'summary' && (
                  <section className="suggestions" aria-label="Suggested security questions">
                    {suggestions.map((suggestion) => (
                      <button
                        type="button"
                        key={suggestion}
                        className="suggestion spotlight"
                        onClick={() => {
                          setQuestion(suggestion);
                          askQuestion(suggestion);
                        }}
                      >
                        <span>{suggestion}</span>
                        <Icon name="Chevron" size={14} className="suggestion-arrow" />
                      </button>
                    ))}
                  </section>
                )}
                <p className="ask-footnote">
                  Press <kbd>/</kbd> to focus the question box. The Security assistant is read-only and cannot change a
                  finding, approve remediation or export data.
                </p>
              </>
            )}
          </>
        )}
      </div>

      <ScopeRail status={status} refreshing={refreshing} onRefresh={refresh} />
    </div>
  );
}
