export type RiskLevel = 'low' | 'medium' | 'high' | 'unknown'

export type RunStatus =
  | 'running'
  | 'completed'
  | 'awaiting_consent'
  | 'partial'
  | 'budget_exceeded'
  | 'refused'
  | 'failed'

export interface Finding {
  signal_id: string
  text: string
  quote: string | null
  source: string | null
}

export interface Report {
  risk_level: RiskLevel
  summary: string
  findings: Finding[]
  recommendations: string[]
  limitations: string
  sources: string[]
}

export interface PendingAction {
  id: string
  tool: string
  target_display: string
  explanation: string
  expires_at: string | null
  state?: 'pending' | 'polling'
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
}

export interface CheckSummary {
  id: string
  kind: 'url' | 'domain' | 'email' | 'message'
  target_display: string
  risk_level: RiskLevel
  sources: string[]
  created_at: string
}

export interface CheckDetail extends CheckSummary {
  report: Report
}

export interface User {
  id: string
  email: string
  created_at: string
}

export interface TokenResponse {
  access_token: string
  token_type: string
  expires_in: number
  user: User
}
