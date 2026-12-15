export type RiskLevel = 'low' | 'medium' | 'high' | 'unknown'

export type RunStatus =
  | 'running'
  | 'completed'
  | 'awaiting_consent'
  | 'partial'
  | 'budget_exceeded'
  | 'refused'
  | 'failed'

export type AuditCheckStatus = 'pass' | 'warn' | 'fail' | 'unknown'

export interface Finding {
  signal_id: string
  text: string
  quote: string | null
  source: string | null
}

export interface BreachItem {
  name: string | null
  title: string | null
  domain: string | null
  breach_date: string | null
  added_date: string | null
  pwn_count: number | null
  data_classes: string[]
  is_verified: boolean | null
  is_sensitive: boolean | null
  is_spam_list: boolean | null
  description: string | null
  disclosure_url: string | null
  attribution: string | null
  is_malware: boolean | null
  is_fabricated: boolean | null
  is_retired: boolean | null
  is_subscription_free: boolean | null
  industry: string | null
}

export interface UsernameAccount {
  site: string
  url: string | null
  tags: string[]
  rank: number | null
}

export interface UsernameUnresolved {
  site: string
  status: string | null
  rank: number | null
}

export interface Report {
  risk_level: RiskLevel
  summary: string
  findings: Finding[]
  recommendations: string[]
  limitations: string
  sources: string[]
  sources_failed?: string[]
  breaches: BreachItem[]
  breach_count: number | null
  breach_source: string | null
  accounts?: UsernameAccount[]
  account_count?: number | null
  account_source?: string | null
  account_checked?: number | null
  account_answered?: number | null
  username_unresolved?: UsernameUnresolved[]
}

export interface PendingAction {
  id: string
  tool: string
  target_display: string
  explanation: string
  expires_at: string | null
  state: string
}

export interface ScanResult {
  ready?: boolean
  uuid?: string
  submitted_url?: string
  final_url?: string
  final_domain?: string
  malicious?: boolean
  score?: number | null
  screenshot?: string | null
  result_url?: string | null
  redirects?: string[]
  redirected_to_other_domain?: boolean
  domains?: string[]
  ips?: string[]
  urls?: string[]
  [key: string]: unknown
}

export interface ChatResponse {
  run_id: string
  conversation_id: string
  status: RunStatus
  reply: string
  report: Report | null
  pending_actions: PendingAction[]
  trace_id: string
  warnings: string[]
  scan_result: ScanResult | null
  target_display?: string | null
  /** A passive site audit asked for in the chat («аудит https://…»). */
  audit_report?: AuditReport | null
  /** An active scan asked for in the chat; it starts only after the user confirms it. */
  lab_offer?: { target: string } | null
}

export interface EmailBreachResponse {
  check_id: string
  status: RunStatus
  target_display: string
  report: Report
  warnings: string[]
  trace_id: string
}

export interface UsernameCheckResponse {
  check_id: string
  status: RunStatus
  target_display: string
  report: Report
  warnings: string[]
  trace_id: string
}

export interface CheckSummary {
  id: string
  kind: 'url' | 'domain' | 'email' | 'message' | 'file' | 'username'
  target_display: string
  risk_level: RiskLevel
  sources: string[]
  created_at: string
}

export interface CheckDetail extends CheckSummary {
  report: Report
}

export interface AuditCheck {
  id: string
  category: string
  title: string
  status: AuditCheckStatus
  details: string
  source: string
}

export interface AuditReport {
  risk_level: RiskLevel
  summary: string
  checks: AuditCheck[]
  privacy: string[]
  potential_inputs: string[]
  recommendations: string[]
  limitations: string
  sources: string[]
}

export interface AuditResponse {
  audit_id: string | null
  status: RunStatus
  target_display: string
  report: AuditReport | null
  warnings: string[]
  trace_id: string
  scan_result: ScanResult | null
}

export interface AuditSummary {
  id: string
  target_display: string
  risk_level: RiskLevel
  status: RunStatus
  sources: string[]
  created_at: string
}

export interface AuditDetail extends AuditSummary {
  report: AuditReport
}

export interface LabStatus {
  enabled: boolean
  zap_available: boolean
  zap_version: string | null
  targets: string[]
  allowlist_enforced: boolean
  requires_operator_role: boolean
  note: string
}

export interface LabAlert {
  plugin_id: string | null
  name: string
  risk: string
  confidence: string | null
  url: string | null
  parameter: string | null
  description: string | null
  solution: string | null
  cwe_id: string | null
  wasc_id: string | null
  count?: number
  urls?: string[]
}

export interface LabReport {
  target: string
  risk_level: RiskLevel
  summary: string
  alerts: LabAlert[]
  counts: Record<string, number>
  total_alerts?: number | null
  explanation?: string | null
  explanation_by?: 'model' | 'template' | null
  limitations: string
  sources: string[]
}

export interface LabResponse {
  scan_id: string | null
  status: RunStatus
  target_display: string
  report: LabReport | null
  warnings: string[]
  trace_id: string
}

export interface LabSummary {
  id: string
  target_display: string
  risk_level: RiskLevel
  status: RunStatus
  created_at: string
}

export interface LabDetail extends LabSummary {
  report: LabReport
}

export type EngagementSeverity = 'high' | 'medium' | 'low' | 'info'

export interface EngagementFinding {
  id: string
  check_id: string
  severity: EngagementSeverity
  title: string
  fix: string
  details: string
}

export interface EngagementProbe {
  path: string
  status: number | null
  note: string | null
}

export interface EngagementReport {
  engagement_id: string
  mode: string
  target: string
  final_url: string
  base_status: number
  requests_used: number
  requests_limit: number
  risk_level: RiskLevel
  findings: EngagementFinding[]
  probes: EngagementProbe[]
  ledger_records: number
  ledger_head: string
  limitations: string
}

export interface EngagementResponse {
  run_id: string | null
  status: RunStatus
  target_display: string
  report: EngagementReport | null
  warnings: string[]
  trace_id: string
}

export interface EngagementStatus {
  enabled: boolean
  requires_operator_role: boolean
  allowlist_enforced: boolean
  signature_required_for_live: boolean
  max_requests_ceiling: number
  rate_limit_per_hour: number
  note: string
}

export interface EngagementSummary {
  id: string
  engagement_id: string
  target_display: string
  mode: string
  risk_level: RiskLevel
  status: RunStatus
  ledger_head: string
  created_at: string
}

export interface EngagementDetail extends EngagementSummary {
  report: EngagementReport
}

export interface EngagementChatTurn {
  role: 'user' | 'assistant'
  content: string
}

export interface EngagementChatResponse {
  reply: string
  source: 'model' | 'template'
  trace_id: string
  context_key?: string | null
}

export interface EngagementChatHistory {
  context_key: string | null
  messages: EngagementChatTurn[]
}

export type UserRole = 'user' | 'lab_operator'

export interface User {
  id: string
  email: string
  role?: UserRole
  created_at: string
}

export interface OAuthProviderInfo {
  id: string
  title: string
}

export interface TokenResponse {
  access_token: string
  token_type: string
  expires_in: number
  user: User
}

export interface FileCheckResponse {
  check_id: string
  status: RunStatus
  target_display: string
  sha256: string
  report: Report
  warnings: string[]
  trace_id: string
}

export interface FileOptions {
  max_upload_mb: number
  virustotal: boolean
  analyzer: boolean
}

export interface FileJob {
  id: string
  reused: boolean
  status: 'running' | 'completed' | 'partial'
  file_name: string
  sha256: string
  size: number
  report: Report
  warnings: string[]
  static: {
    available: boolean
    kind: string | null
    pe: {
      machine: string | null
      dll: boolean | null
      subsystem: string | null
      compiled_at: string | null
      signed: boolean | null
      packed: boolean | null
    } | null
    archive: {
      format: string | null
      encrypted: boolean | null
      password_used: string | null
      members_total: number | null
      truncated: boolean | null
      bomb_suspected: boolean | null
    } | null
    script: {
      language: string | null
      lines: number | null
      truncated: boolean
      indicators: { kind: string | null; line: number | null; match: string | null }[]
    } | null
    antivirus: {
      engine: string | null
      status: string | null
      infected: boolean
      signatures: string[]
    } | null
    members: { name: string; size: number | null; sha256: string | null }[]
  }
  virustotal: {
    requested: boolean
    state: string | null
    malicious: number | null
    suspicious: number | null
    permalink: string
  }
  check_id: string | null
}

export interface Health {
  status: string
  version: string
  data_mode?: 'live' | 'snapshot'
  snapshot_captured_at?: string | null
}
