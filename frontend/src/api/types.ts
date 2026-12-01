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
}

export interface ChatResponse {
  run_id: string
  status: RunStatus
  reply: string
  report: Report | null
  pending_actions: PendingAction[]
  trace_id: string
}

export interface CheckSummary {
  id: string
  kind: 'url' | 'domain' | 'email' | 'message'
  target_display: string
  risk_level: RiskLevel
  sources: string[]
  created_at: string
}
