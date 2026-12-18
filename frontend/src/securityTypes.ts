/** Response shapes for the security API used by the Security workspace. */

export type SecurityMode = 'auto' | 'lookup' | 'narrative' | 'summary';

export type SecurityRisk = {
  score: number;
  band: 'critical' | 'high' | 'medium' | 'low' | string;
  algorithm?: string;
  factors?: Record<string, unknown>;
};

export type SecurityRiskFlags = {
  missing_inputs: string[];
  cvss_estimated: boolean;
  top_driver: string | null;
};

export type SecurityRiskContribution = {
  key: string;
  label: string;
  input: boolean | number | string | null;
  points: number | null;
  max_points: number;
  missing: boolean;
  estimated: boolean;
  note: string;
};

/** The stored risk-v1 score with every factor, read back without recomputing it. */
export type SecurityRiskBreakdown = {
  algorithm: string;
  score: number;
  band: string;
  computed_at?: string | null;
  contributions: SecurityRiskContribution[];
  missing_inputs: string[];
  cvss_estimated: boolean;
  complete: boolean;
};

export type SecurityRemediationTask = {
  id: number;
  status: string;
  approved_by?: string | null;
  approved_at?: string | null;
  external_ticket_id?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
};

export type SecurityFindingHistory = {
  id: number;
  event: string;
  from_status?: string | null;
  to_status?: string | null;
  actor_id?: number | null;
  created_at?: string | null;
};

export type SecurityFindingObservation = {
  count: number;
  first_observed_at?: string | null;
  last_observed_at?: string | null;
};

export type SecurityFindingEvidence = {
  vulnerability?: SecurityVulnerability | null;
  patches: SecurityPatch[];
  advisories: SecurityAdvisory[];
  patch_available: boolean;
  observations: SecurityFindingObservation;
  scanner: {
    connector?: string | null;
    severity?: string | null;
    port?: number | null;
    protocol?: string | null;
    service?: string | null;
    last_seen_estimated?: boolean;
  };
};

export type SecurityFindingDetail = SecurityFinding & {
  found: boolean;
  asset?: SecurityAsset | null;
  vulnerability?: SecurityVulnerability | null;
  advisory?: SecurityAdvisory | null;
  remediation_tasks?: SecurityRemediationTask[];
  history?: SecurityFindingHistory[];
};

export type SecurityFindingWorkup = {
  found: boolean;
  finding?: SecurityFindingDetail;
  risk?: SecurityRiskBreakdown | null;
  evidence?: SecurityFindingEvidence;
  triage?: SecurityTriageOptions | null;
};

export type SecurityTriageAssignee = {
  id: number;
  username: string;
  role?: string;
  active?: boolean;
};

/** The transitions and assignees the current caller may use; `can_triage` is false for a read-only viewer. */
export type SecurityTriageOptions = {
  finding_id: number;
  status: string;
  can_triage: boolean;
  allowed_transitions: string[];
  reopen_allowed: boolean | null;
  assigned_to: SecurityTriageAssignee | null;
  assignees: SecurityTriageAssignee[];
  assignees_truncated: boolean;
};

export type SecurityTriageRequest = {
  status?: string;
  assigned_to?: number | null;
  comment?: string;
};

export type SecurityTriageResult = {
  finding_id: number;
  status: string;
  assigned_to: number | null;
  changed: boolean;
  events: string[];
  reopened: boolean;
};

/** One row of the risk queue: the readable finding plus the gaps and the factor that moved it most. */
export type SecurityRiskQueueItem = SecurityFinding & {
  resolved_at?: string | null;
  risk_flags?: SecurityRiskFlags | null;
};

export type SecurityRiskQueue = {
  findings: SecurityRiskQueueItem[];
  total_visible: number;
  next_offset: number | null;
  ambiguous: boolean;
  risk_algorithm: string;
  band_counts: Record<'critical' | 'high' | 'medium' | 'low' | 'unscored', number>;
  candidates?: SecurityAmbiguousAsset[];
};

export type SecurityFinding = {
  id: number;
  external_id: string;
  asset_id: number;
  asset_name: string;
  cve_id?: string | null;
  title?: string;
  status?: string;
  scanner_severity?: string;
  first_seen?: string | null;
  last_seen?: string | null;
  stale?: boolean;
  risk?: SecurityRisk | null;
  risk_score?: number | null;
};

export type SecurityAssetIdentifier = { kind?: string; value: string };

export type SecurityAsset = {
  id: number;
  asset_key?: string;
  name: string;
  kind?: string;
  business_unit?: string | null;
  criticality?: string;
  exposure?: string | null;
  data_classification?: string | null;
  environment?: string;
  status?: string;
  first_seen?: string | null;
  last_seen?: string | null;
  identifiers?: SecurityAssetIdentifier[];
  readable_findings_count?: number;
  stale_active_findings?: number;
  /** Present on scan-summary assets: the active findings behind the row's stored score. */
  active_findings?: number;
  highest_risk?: SecurityRisk | null;
};

/** Asset detail: inventory facts plus the readable findings the score used. */
export type SecurityAssetDetail = {
  found: boolean;
  ambiguous?: boolean;
  candidates?: SecurityAmbiguousAsset[];
  asset?: SecurityAsset;
  identifiers?: SecurityAssetIdentifier[];
  findings_by_status?: Record<string, number>;
  readable_findings_count?: number;
  active_findings_count?: number;
  active_risk_bands?: Record<'critical' | 'high' | 'medium' | 'low' | 'unscored', number>;
  highest_active_risk?: SecurityRisk | null;
  stale_active_findings?: number;
  recent_findings?: SecurityFinding[];
};

/** One readable asset affected by a CVE, with the strongest stored risk among its active findings. */
export type SecurityAffectedAsset = {
  id: number;
  name: string;
  asset_key?: string;
  criticality?: string;
  exposure?: string | null;
  environment?: string | null;
  active_findings: number;
  highest_risk?: SecurityRisk | null;
};

/** CVE detail: public metadata, readable affected assets and linked patches/advisories. */
export type SecurityCveDetail = {
  found: boolean;
  cve?: SecurityVulnerability | null;
  patches: SecurityPatch[];
  advisories: SecurityAdvisory[];
  affected_asset_count: number;
  affected_assets_complete: boolean;
  affected_assets: SecurityAffectedAsset[];
  affected_assets_truncated: boolean;
};

export type SecurityVulnerability = {
  id: number;
  canonical_id: string;
  title?: string;
  description?: string;
  severity?: string;
  cvss_version?: string | null;
  cvss_score?: number | null;
  cvss_vector?: string | null;
  epss_score?: number | null;
  kev?: boolean;
  published_at?: string | null;
  modified_at?: string | null;
  source_url?: string | null;
  status?: string;
};

export type SecurityPatch = {
  id: number;
  patch_id: string;
  vendor?: string | null;
  title?: string;
  version?: string | null;
  release_date?: string | null;
  url?: string | null;
};

export type SecurityAdvisory = {
  id: number;
  advisory_id: string;
  vendor?: string | null;
  title?: string;
  url?: string | null;
  published_at?: string | null;
  updated_at?: string | null;
  severity?: string;
  document_id?: number | null;
};

export type SecurityAmbiguousAsset = { id: number; asset_key?: string; name: string };
export type SecurityNotFound = { kind: string; id: string };

/** One finished, non-dry import run as the analyst-facing scan list reports it. */
export type SecurityScan = {
  id: number;
  connector_id: number;
  connector?: string | null;
  status: string;
  scan_complete: boolean;
  complete_snapshot: boolean;
  started_at?: string | null;
  finished_at?: string | null;
  observed_findings: number;
  observed_assets: number;
  observations_available: boolean;
  restricted_findings_excluded: boolean;
};

export type SecurityScanList = {
  scans: SecurityScan[];
  total_visible: number;
  next_offset: number | null;
  scope: string;
};

export type SecurityScanCounts = {
  findings: number;
  assets: number;
  cves: number;
  active_findings: number;
  active_assets: number;
  stale_findings: number;
  stale_active_findings: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
  observations_available: boolean;
};

export type SecurityScanRisk = {
  band_counts: Record<'critical' | 'high' | 'medium' | 'low' | 'unscored', number>;
  scored: number;
  unscored: number;
  risk_as_of?: string | null;
};

export type SecurityScanTopAsset = {
  id: number;
  name: string;
  asset_key?: string;
  criticality?: string;
  environment?: string;
  active_findings: number;
  highest_risk?: SecurityRisk | null;
};

export type SecurityScanCompleteness = {
  complete: boolean;
  scope: string;
  scan_complete: boolean;
  observations_available: boolean;
  restricted_findings_excluded: boolean;
  findings_truncated: boolean;
  assets_truncated: boolean;
};

/** One finished scan's readable observations, with risk read as of now rather than scan time. */
export type SecurityScanSummary = {
  found: boolean;
  scan: SecurityScan;
  counts: SecurityScanCounts;
  risk: SecurityScanRisk;
  top_findings: SecurityFinding[];
  top_assets: SecurityScanTopAsset[];
  next_steps: string[];
  completeness: SecurityScanCompleteness;
};

/** The compact scan row carried in an answer's structured evidence. */
export type SecurityScanEvidence = {
  id: number;
  connector?: string | null;
  status: string;
  started_at?: string | null;
  finished_at?: string | null;
  counts: Partial<SecurityScanCounts>;
  risk?: Partial<SecurityScanRisk>;
  next_steps?: string[];
};

export type SecurityStructured = {
  vulnerabilities: SecurityVulnerability[];
  patches: SecurityPatch[];
  advisories: SecurityAdvisory[];
  assets: SecurityAsset[];
  findings: SecurityFinding[];
  scans?: SecurityScanEvidence[];
  ambiguous_assets: SecurityAmbiguousAsset[];
  not_found: SecurityNotFound[];
  counts: Record<string, number | string | boolean | null>;
  affected_assets_complete?: boolean;
};

export type SecurityCitation =
  | {
      kind: 'vulnerability';
      id: number;
      canonical_id: string;
      severity?: string;
      source_url?: string | null;
    }
  | {
      kind: 'patch';
      id: number;
      patch_id: string;
      version?: string | null;
      url?: string | null;
    }
  | {
      kind: 'advisory';
      id: number;
      advisory_id: string;
      title?: string;
      severity?: string;
      url?: string | null;
    }
  | {
      kind: 'asset';
      id: number;
      name: string;
      asset_key?: string;
      criticality?: string;
    }
  | {
      kind: 'finding';
      id: number;
      external_id: string;
      asset_id?: number;
      asset_name?: string;
    }
  | {
      kind: 'scan';
      id: number;
      connector?: string | null;
      status: string;
      started_at?: string | null;
      finished_at?: string | null;
    }
  | {
      kind: 'document';
      document_id: number;
      chunk_id: number;
      filename: string;
      security_kind?: string;
      lifecycle?: string;
      excerpt?: string;
    };

export type SecurityToolCall = {
  tool: string;
  ok: boolean;
  summary: string;
};

export type SecurityAskRequest = {
  question: string;
  mode: SecurityMode;
  limit: number;
  scan_id?: number;
};

export type SecurityFeedbackRating = 'useful' | 'not_useful' | 'incorrect' | 'unsafe';
export type SecurityFeedbackReason = 'wrong_fact' | 'missing_source' | 'stale_data' | 'access_issue' | 'other';
export type SecurityFeedbackStatus = 'new' | 'reviewing' | 'resolved' | 'dismissed';

export type SecurityFeedbackRequest = {
  answer_id: string;
  rating: SecurityFeedbackRating;
  reason?: SecurityFeedbackReason | null;
  comment?: string | null;
};

export type SecurityFeedback = {
  id: number;
  answer_id: string;
  rating: SecurityFeedbackRating;
  reason: SecurityFeedbackReason | null;
  status: SecurityFeedbackStatus;
  created_at: string;
};

export type SecurityFeedbackReviewStatus = 'reviewing' | 'resolved' | 'dismissed';

export type SecurityFeedbackReviewItem = {
  id: number;
  answer_id: string;
  rating: SecurityFeedbackRating;
  reason: SecurityFeedbackReason | null;
  comment: string | null;
  status: SecurityFeedbackStatus;
  submitted_by: string;
  created_at: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  review_note: string | null;
};

export type SecurityFeedbackSummary = {
  total: number;
  open: number;
  reviewed: number;
  by_rating: Record<SecurityFeedbackRating, number>;
  by_reason: Record<SecurityFeedbackReason, number>;
  by_status: Record<SecurityFeedbackStatus, number>;
};

export type SecurityFeedbackQueue = {
  feedback: SecurityFeedbackReviewItem[];
  total_visible: number;
  limit: number;
  offset: number;
  has_more: boolean;
  next_offset: number | null;
};

export type SecurityFeedbackReviewRequest = {
  status: SecurityFeedbackReviewStatus;
  /** Omitted keeps a note saved by an earlier `reviewing` transition. */
  note?: string;
};

export type SecurityFeedbackReviewResult = {
  id: number;
  status: SecurityFeedbackStatus;
  reviewed_by: string;
  reviewed_at: string;
};

export type SecurityAskResponse = {
  /** The persisted trace id; null when tracing is unavailable. Feedback needs this id. */
  answer_id: string | null;
  answer: string;
  intent: string;
  citations: SecurityCitation[];
  structured: SecurityStructured;
  tool_calls: SecurityToolCall[];
  generation_mode: string;
  withheld_reason: string | null;
  prompt_version: string;
  truncated: boolean;
};

export type SecurityStatus = {
  scope: 'readable' | string;
  assets: number;
  documents: number;
  findings: Record<string, number>;
  findings_total: number;
  stale_active_findings: number;
  latest_asset_seen?: string | null;
  latest_import_at?: string | null;
  freshness_days: number;
  stale_cutoff?: string | null;
  checked_at?: string | null;
};

export type SecurityConnector = {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  status: string;
  schedule?: string | null;
  last_run_at?: string | null;
  last_success_at?: string | null;
};

export type SecurityAdminRun = {
  id: number;
  connector_id: number;
  status: string;
  complete_snapshot: boolean;
  dry_run: boolean;
  started_at?: string | null;
  finished_at?: string | null;
  records_seen: number;
  records_created: number;
  records_updated: number;
  records_skipped: number;
  records_failed: number;
};

export type SecurityAdminStatus = {
  scope: 'global' | string;
  assets: number;
  findings: Record<string, number>;
  findings_total: number;
  vulnerabilities: number;
  advisories: number;
  patches: number;
  connectors: SecurityConnector[];
  recent_runs: SecurityAdminRun[];
  latest_import_at?: string | null;
  freshness_days: number;
  checked_at?: string | null;
};

export type SecurityImportRun = {
  run_id: number;
  connector_id: number;
  connector_name: string;
  status: string;
  dry_run: boolean;
  complete_snapshot: boolean;
  started_at: string;
  finished_at?: string | null;
  records_seen: number;
  records_created: number;
  records_updated: number;
  records_skipped: number;
  records_failed: number;
  error: string;
  cursor_before?: string | null;
  cursor_after?: string | null;
};

export type SecurityImportResult = {
  run_id: number;
  connector_id: number;
  connector_name: string;
  file_format: string;
  status: string;
  dry_run: boolean;
  complete_snapshot: boolean;
  records_seen: number;
  records_created: number;
  records_updated: number;
  records_skipped: number;
  records_failed: number;
  findings_closed: number;
  error: string;
  errors: string[];
  started_at: string;
  finished_at: string;
};

export type SecurityImportHistory = {
  runs: SecurityImportRun[];
  has_more: boolean;
};

export type SecurityFindingList = {
  findings: SecurityFinding[];
  total_visible: number;
  next_offset: number | null;
  ambiguous?: boolean;
};

export type SecurityVulnerabilityList = {
  vulnerabilities: SecurityVulnerability[];
  total_visible: number;
  next_offset: number | null;
};
