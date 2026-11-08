/** Response shapes for the administrator-only firewall API. */

export type FirewallDirection = 'INBOUND' | 'OUTBOUND';
export type FirewallAction = 'ALLOW' | 'BLOCK';
export type FirewallProtocol = 'TCP' | 'UDP' | 'ICMP';
export type FirewallSeverity = 'low' | 'medium' | 'high';
export type FirewallAlertStatus = 'open' | 'acknowledged';

export type FirewallTimelineBucket = {
  bucket: string;
  total: number;
  blocked: number;
  allowed: number;
};

export type FirewallRuleCount = {
  rule: string;
  label: string;
  count: number;
};

export type FirewallBlockedSource = {
  src_ip: string;
  blocked: number;
  targeted_ports: number;
};

export type FirewallStatus = {
  scope: string;
  events_total: number;
  events_blocked: number;
  events_allowed: number;
  blocked_sources: number;
  alerts_total: number;
  alerts_high: number;
  alerts_open: number;
  alerts_acknowledged: number;
  severity_counts: Record<FirewallSeverity, number>;
  rule_counts: FirewallRuleCount[];
  top_blocked_sources: FirewallBlockedSource[];
  timeline: FirewallTimelineBucket[];
  latest_event_at?: string | null;
  latest_alert_at?: string | null;
  latest_import_at?: string | null;
  checked_at?: string | null;
};

export type FirewallEvent = {
  id: number;
  timestamp: string;
  direction: FirewallDirection;
  action: FirewallAction;
  protocol: FirewallProtocol;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
};

export type FirewallEventPage = {
  events: FirewallEvent[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  next_offset: number | null;
};

export type FirewallAlert = {
  id: number;
  timestamp: string;
  rule: string;
  rule_label: string;
  severity: FirewallSeverity;
  src_ip: string;
  details: string;
  status: FirewallAlertStatus;
  acknowledged_at?: string | null;
  acknowledged_by: string;
};

export type FirewallAlertPage = {
  alerts: FirewallAlert[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  next_offset: number | null;
};

export type FirewallImportRun = {
  run_id: number;
  actor: string;
  file_name: string;
  status: string;
  dry_run: boolean;
  events_parsed: number;
  events_inserted: number;
  events_duplicate: number;
  alerts_generated: number;
  alerts_inserted: number;
  skipped: number;
  error: string;
  errors: string[];
  started_at: string;
  finished_at?: string | null;
};

export type FirewallImportResult = Omit<FirewallImportRun, 'actor'>;

export type FirewallImportHistory = {
  runs: FirewallImportRun[];
  limit: number;
  offset: number;
  has_more: boolean;
  next_offset: number | null;
};
