// Typed API boundary: centralizes the selected workspace API, session credentials, and response shapes.
import type {
  SecurityAdminStatus,
  SecurityAskRequest,
  SecurityAskResponse,
  SecurityAssetDetail,
  SecurityFeedback,
  SecurityFeedbackQueue,
  SecurityFeedbackRating,
  SecurityFeedbackRequest,
  SecurityFeedbackReviewRequest,
  SecurityFeedbackReviewResult,
  SecurityFeedbackStatus,
  SecurityFeedbackSummary,
  SecurityCveDetail,
  SecurityFindingList,
  SecurityFindingWorkup,
  SecurityImportHistory,
  SecurityImportResult,
  SecurityRiskQueue,
  SecurityScanList,
  SecurityScanSummary,
  SecurityStatus,
  SecurityTriageRequest,
  SecurityTriageResult,
  SecurityVulnerabilityList,
} from './securityTypes';
import type {
  FirewallAlert,
  FirewallAlertPage,
  FirewallAlertStatus,
  FirewallEventPage,
  FirewallImportHistory,
  FirewallImportResult,
  FirewallStatus,
} from './firewallTypes';

// The desktop shell serves the UI from its bundled app:// origin and talks to either local or Company API.
const configuredApiOrigin = document.querySelector<HTMLMetaElement>('meta[name="cybershadow-api-origin"]')?.content || '';
export const API = configuredApiOrigin.startsWith('__CYBERSHADOW_') ? window.location.origin : configuredApiOrigin;

export type Citation = {
  document_id: number;
  filename: string;
  excerpt: string;
  score?: number;
  source?: string;
  section?: number;
  lifecycle?: string;
};

export type Passage = {
  chunk_id: number;
  document_id: number;
  filename: string;
  passage: string;
  lifecycle?: string;
};

export type AnswerState = {
  at: number;
  question: string;
  answer: string;
  citations: Citation[];
  closest_passages: Passage[];
  generation_mode: string;
  history_mode?: boolean;
};

export type User = {
  id: number;
  username: string;
  role: 'admin' | 'manager' | 'employee' | string;
  temporary_role?: 'viewer' | 'manager' | 'freelancer' | 'intern' | null;
  expires_at?: string | null;
};

export type Doc = {
  id: number;
  filename: string;
  source: string;
  status: string;
  lifecycle?: string;
  allowed_roles: string;
  effective_at?: string;
  created_at?: string;
  folder_id?: number | null;
  folder_path?: string | null;
  supersedes_id?: number | null;
  revision_root_id?: number | null;
};

export type CompanyFolder = { id: number; name: string; parent_id: number | null; path: string; access_level: 'viewer' | 'contributor' | 'manager' };

export type ViewerTarget = { id: number; filename: string; excerpt?: string };

export type Tab = 'Ask' | 'Chat' | 'Assistant' | 'Documents' | 'Security' | 'Firewall' | 'Settings' | 'Admin';

function errorMessage(detail: unknown, fallback: string): string {
  if (typeof detail === 'string' && detail.trim()) return detail;
  if (!Array.isArray(detail)) return fallback;
  const issues = detail.map((value) => {
    if (typeof value === 'string') return value;
    if (!value || typeof value !== 'object') return '';
    const issue = value as { loc?: unknown; msg?: unknown };
    const location = Array.isArray(issue.loc) ? issue.loc.filter((part): part is string => typeof part === 'string') : [];
    const field = location[location.length - 1];
    const message = typeof issue.msg === 'string' ? issue.msg.replace(/^Value error,\s*/i, '') : '';
    return [field, message].filter(Boolean).join(': ');
  }).filter(Boolean);
  return issues.length ? issues.join(' · ') : fallback;
}

export function call(path: string, options: RequestInit = {}) {
  return fetch(API + path, {
    ...options,
    // The session is an HttpOnly cookie: the app renderer attaches it automatically and scripts never see the JWT.
    credentials: 'include',
  }).then(async (r) => {
    const body = await r.json().catch(() => ({}));
    if (!r.ok)
      throw Object.assign(new Error(errorMessage(body?.detail, r.statusText || 'The request failed.')), {
        status: r.status,
      });
    return body;
  });
}

export type DocumentPage = {
  documents: Doc[];
  limit: number;
  offset: number;
  has_more: boolean;
  next_offset: number | null;
};

export function documentPage(offset = 0, limit = 100): Promise<DocumentPage> {
  return call('/api/v1/documents?limit=' + limit + '&offset=' + offset);
}

/** Load every authorized document through the bounded API instead of requesting an unbounded list. */
export async function loadAllDocuments(pageSize = 100): Promise<Doc[]> {
  const documents: Doc[] = [];
  let offset = 0;
  for (;;) {
    const page: DocumentPage = await documentPage(offset, pageSize);
    documents.push(...page.documents);
    if (!page.has_more || page.next_offset === null) return documents;
    if (page.next_offset <= offset) throw new Error('Document pagination did not advance');
    offset = page.next_offset;
  }
}

export function loadSecurityStatus(): Promise<SecurityStatus> {
  return call('/api/v1/security/status');
}

export function askSecurity(payload: SecurityAskRequest, signal?: AbortSignal): Promise<SecurityAskResponse> {
  return call('/api/v1/security/ask', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  });
}

/** Rate one answer the caller owns. Absent, malformed and foreign answer ids all return 404. */
export function submitSecurityFeedback(payload: SecurityFeedbackRequest): Promise<SecurityFeedback> {
  return call('/api/v1/security/feedback', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export type SecurityFeedbackQueueQuery = {
  status?: 'open' | SecurityFeedbackStatus;
  rating?: SecurityFeedbackRating | '';
  limit?: number;
  offset?: number;
};

/** Administrator-only aggregate counts; comments and review notes are never included. */
export function securityFeedbackSummary(): Promise<SecurityFeedbackSummary> {
  return call('/api/v1/security/feedback/summary');
}

/** Administrator-only paged review queue, newest first, including comments and review notes. */
export function securityFeedbackReviewQueue(
  params: SecurityFeedbackQueueQuery = {},
): Promise<SecurityFeedbackQueue> {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') search.set(key, String(value));
  }
  return call('/api/v1/security/feedback/review?' + search.toString());
}

/** Apply one review transition. The server owns the transition table and refuses terminal rewrites with 409. */
export function reviewSecurityFeedback(
  feedbackId: number,
  payload: SecurityFeedbackReviewRequest,
): Promise<SecurityFeedbackReviewResult> {
  return call(`/api/v1/security/feedback/${feedbackId}/review`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

/** The first readable findings, used to build question suggestions without inventing record ids. */
export function securityFindings(limit = 1): Promise<SecurityFindingList> {
  return call(`/api/v1/security/findings?limit=${limit}`);
}

/** Public CVE metadata, ordered by KEV then severity, used to build question suggestions. */
export function securityVulnerabilities(limit = 1): Promise<SecurityVulnerabilityList> {
  return call(`/api/v1/security/vulnerabilities?limit=${limit}`);
}

export type SecurityRiskQueueQuery = {
  asset_id?: number;
  asset_identifier?: string;
  cve_id?: string;
  status?: string;
  band?: string;
  limit?: number;
  offset?: number;
};

/** Readable findings ordered by risk-v1, with per-row input gaps and readable band counts. */
export function securityRiskQueue(params: SecurityRiskQueueQuery = {}): Promise<SecurityRiskQueue> {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') search.set(key, String(value));
  }
  return call('/api/v1/security/risk-queue?' + search.toString());
}

export type SecurityRiskQueueExport = {
  blob: Blob;
  filename: string;
  rows: number;
  total: number;
  truncated: boolean;
};

/**
 * Download the readable risk queue with the same filters as the page. The endpoint returns a CSV attachment, so this
 * uses a blob-aware fetch instead of the JSON-only `call()` helper.
 */
export async function securityExportRiskQueue(
  params: SecurityRiskQueueQuery = {},
): Promise<SecurityRiskQueueExport> {
  const search = new URLSearchParams();
  for (const key of ['asset_id', 'asset_identifier', 'cve_id', 'status', 'band'] as const) {
    const value = params[key];
    if (value !== undefined && value !== null && value !== '') search.set(key, String(value));
  }
  const response = await fetch(API + '/api/v1/security/risk-queue/export?' + search.toString(), {
    credentials: 'include',
  });
  if (!response.ok) {
    throw Object.assign(new Error((await response.json().catch(() => ({}))).detail || response.statusText), {
      status: response.status,
    });
  }
  const disposition = response.headers.get('Content-Disposition') || '';
  const filename = /filename="?([^";]+)"?/i.exec(disposition)?.[1];
  const count = (name: string) => {
    const value = Number(response.headers.get(name));
    return Number.isFinite(value) ? value : 0;
  };
  return {
    blob: await response.blob(),
    filename: filename || 'cybershadow-risk-queue.csv',
    rows: count('X-Export-Rows'),
    total: count('X-Export-Total'),
    truncated: response.headers.get('X-Export-Truncated') === 'true',
  };
}

/** One finding with its stored score explained and the evidence behind it. */
export function securityFindingRisk(reference: string): Promise<SecurityFindingWorkup> {
  return call(`/api/v1/security/findings/${encodeURIComponent(reference)}/risk`);
}

/** Record a status change, an assignment and/or a comment under the folder-manager rule. */
export function securityTriageFinding(
  findingId: number,
  payload: SecurityTriageRequest,
): Promise<SecurityTriageResult> {
  return call(`/api/v1/security/findings/${findingId}/triage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

/** One readable asset with inventory facts, active risk bands and its newest findings. */
export function securityAsset(assetId: number): Promise<SecurityAssetDetail> {
  return call(`/api/v1/security/assets/${assetId}`);
}

/** One CVE with readable affected assets, patches and advisories. */
export function securityVulnerabilityDetail(reference: string): Promise<SecurityCveDetail> {
  return call(`/api/v1/security/vulnerabilities/${encodeURIComponent(reference)}`);
}

/** Recent finished, non-dry scans with readable observation counts. */
export function securityScans(limit = 12, offset = 0): Promise<SecurityScanList> {
  return call(`/api/v1/security/scans?limit=${limit}&offset=${offset}`);
}

/** One finished scan: readable counts, current risk bands and bounded next steps. */
export function securityScanSummary(scanId: number): Promise<SecurityScanSummary> {
  return call(`/api/v1/security/scans/${scanId}/summary`);
}

/** Administrator-only global connector health and imported record counts. */
export function loadSecurityAdminStatus(): Promise<SecurityAdminStatus> {
  return call('/api/v1/security/admin/status');
}

/** Administrator-only, newest-first import run history. */
export function securityImportRuns(limit = 25, offset = 0, connectorName = ''): Promise<SecurityImportHistory> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (connectorName) params.set('connector_name', connectorName);
  return call('/api/v1/security/imports?' + params.toString());
}

/** Upload a bounded scanner or CVE snapshot; the server owns parsing and authorization. */
export function importSecurity(kind: 'scanner' | 'cve', body: FormData): Promise<SecurityImportResult> {
  return call(`/api/v1/security/imports/${kind}`, { method: 'POST', body });
}

export type FirewallEventQuery = {
  limit?: number;
  offset?: number;
  direction?: string;
  action?: string;
  protocol?: string;
  src_ip?: string;
  since?: string;
  until?: string;
};

export type FirewallAlertQuery = {
  limit?: number;
  offset?: number;
  severity?: string;
  rule?: string;
  src_ip?: string;
  status?: string;
};

/** Administrator-only global firewall counts, rule breakdown and bounded activity timeline. */
export function loadFirewallStatus(bucketMinutes = 5): Promise<FirewallStatus> {
  const params = new URLSearchParams({ bucket_minutes: String(bucketMinutes) });
  return call('/api/v1/firewall/status?' + params.toString());
}

/** Administrator-only newest-first events with server-validated filters. */
export function firewallEvents(query: FirewallEventQuery = {}): Promise<FirewallEventPage> {
  const params = new URLSearchParams({
    limit: String(query.limit ?? 50),
    offset: String(query.offset ?? 0),
  });
  for (const key of ['direction', 'action', 'protocol', 'src_ip', 'since', 'until'] as const) {
    const value = query[key];
    if (value) params.set(key, value);
  }
  return call('/api/v1/firewall/events?' + params.toString());
}

/** Administrator-only newest-first detection alerts with severity, rule, source and status filters. */
export function firewallAlerts(query: FirewallAlertQuery = {}): Promise<FirewallAlertPage> {
  const params = new URLSearchParams({
    limit: String(query.limit ?? 50),
    offset: String(query.offset ?? 0),
  });
  for (const key of ['severity', 'rule', 'src_ip', 'status'] as const) {
    const value = query[key];
    if (value) params.set(key, value);
  }
  return call('/api/v1/firewall/alerts?' + params.toString());
}

/** Acknowledge or reopen one alert; the evidence itself never changes. */
export function setFirewallAlertStatus(id: number, status: FirewallAlertStatus): Promise<FirewallAlert> {
  return call(`/api/v1/firewall/alerts/${id}/status`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  });
}

/** Administrator-only newest-first firewall import history. */
export function firewallImportRuns(limit = 25, offset = 0): Promise<FirewallImportHistory> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return call('/api/v1/firewall/imports?' + params.toString());
}

/** Upload one bounded firewall log; dry runs keep the run record but roll back events and alerts. */
export function importFirewallLog(body: FormData): Promise<FirewallImportResult> {
  return call('/api/v1/firewall/imports', { method: 'POST', body });
}

export function firstLines(text: string) {
  return text
    .replace(/^#+\s+/gm, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 190);
}

export function fmtDate(v: unknown) {
  const t = v ? new Date(v as string) : null;
  return t && !isNaN(t.getTime())
    ? t.toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' })
    : '';
}

export function fileExt(name: string) {
  const i = name.lastIndexOf('.');
  return (i > 0 ? name.slice(i + 1) : 'file').slice(0, 4).toUpperCase();
}

export function isComposing(e: React.KeyboardEvent) {
  return e.nativeEvent.isComposing || e.keyCode === 229;
}

export type Source = {
  document_id: number | null;
  filename: string;
  chunk_id?: number;
  excerpt?: string;
  score?: number;
  url?: string;
  kind?: 'document' | 'web';
};

export type AgentStep = { tool: string; arguments?: Record<string, unknown>; ok: boolean; summary: string };

export type AgentProposal = {
  token: string;
  tool: string;
  arguments: { filename?: string; content?: string } & Record<string, unknown>;
};

export type AgentResult = {
  at: number;
  question: string;
  answer: string;
  sources: Source[];
  pending: AgentProposal[];
  steps: AgentStep[];
  generation_mode: string;
};

export type AgentToolInfo = { enabled: boolean; tools: { name: string; description: string; writes: boolean }[] };

export type UserFileRow = { id: number; filename: string; size_bytes: number; created_at?: string | null };

export function callText(path: string) {
  return fetch(API + path, { credentials: 'include' }).then(async (r) => {
    if (!r.ok)
      throw Object.assign(new Error((await r.json().catch(() => ({}))).detail || r.statusText), { status: r.status });
    return r.text();
  });
}

