import type {
  AuditDetail,
  AuditResponse,
  AuditSummary,
  ChatResponse,
  CheckDetail,
  CheckSummary,
  EmailBreachResponse,
  EngagementChatHistory,
  EngagementChatResponse,
  EngagementChatTurn,
  EngagementDetail,
  EngagementReport,
  EngagementResponse,
  EngagementStatus,
  EngagementSummary,
  FileCheckResponse,
  FileJob,
  FileOptions,
  Health,
  LabDetail,
  LabReport,
  LabResponse,
  LabStatus,
  LabSummary,
  OAuthProviderInfo,
  TokenResponse,
  User,
  UsernameCheckResponse,
} from './types'

const BASE = '/api'
export const TOKEN_KEY = 'cyberwatch_token'

export class ApiError extends Error {
  status: number
  detail: string

  constructor(status: number, detail: string) {
    super(detail)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
  }
}

function storedToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

function detailFrom(payload: unknown, fallback: string): string {
  if (typeof payload === 'string') return payload
  if (payload && typeof payload === 'object' && 'detail' in payload) {
    const detail = (payload as { detail: unknown }).detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail)) {
      return detail
        .map((item) => (typeof item === 'object' && item && 'msg' in item ? String(item.msg) : ''))
        .filter(Boolean)
        .join('; ')
    }
  }
  return fallback
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (!(init.body instanceof FormData)) headers.set('Content-Type', 'application/json')
  const token = storedToken()
  if (token) headers.set('Authorization', `Bearer ${token}`)

  const response = await fetch(`${BASE}${path}`, { ...init, headers })
  if (response.status === 401 && token) {
    window.dispatchEvent(new CustomEvent('auth:unauthorized'))
  }
  if (!response.ok) {
    let payload: unknown = null
    try {
      payload = await response.json()
    } catch {
      payload = null
    }
    throw new ApiError(response.status, detailFrom(payload, `HTTP ${response.status}`))
  }
  if (response.status === 204) {
    return undefined as T
  }
  return (await response.json()) as T
}

export const api = {
  register: (email: string, password: string) =>
    request<TokenResponse>('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  login: (email: string, password: string) =>
    request<TokenResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  me: () => request<User>('/auth/me'),
  health: () => request<Health>('/health'),
  authOptions: () =>
    request<{ providers: OAuthProviderInfo[]; demo_enabled: boolean }>('/auth/options'),
  oauthStartUrl: (provider: string) => `${BASE}/auth/oauth/${encodeURIComponent(provider)}/start`,
  chat: (message: string, conversationId?: string | null) =>
    request<ChatResponse>('/chat', {
      method: 'POST',
      body: JSON.stringify({ message, conversation_id: conversationId ?? null }),
    }),
  confirmAction: (id: string) =>
    request<ChatResponse>(`/actions/${id}/confirm`, { method: 'POST' }),
  cancelAction: (id: string) =>
    request<void>(`/actions/${id}/cancel`, { method: 'POST' }),
  listChecks: () => request<CheckSummary[]>('/checks'),
  getCheck: (id: string) => request<CheckDetail>(`/checks/${id}`),
  deleteCheck: (id: string) => request<void>(`/checks/${id}`, { method: 'DELETE' }),
  checkEmail: (email: string) =>
    request<EmailBreachResponse>('/breach/email', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),
  checkUsername: (username: string) =>
    request<UsernameCheckResponse>('/username/check', {
      method: 'POST',
      body: JSON.stringify({ username }),
    }),
  fileOptions: () => request<FileOptions>('/files/options'),
  analyzeFile: (file: File, sendVirustotal: boolean, conversationId?: string) => {
    const form = new FormData()
    form.append('file', file)
    form.append('send_virustotal', String(sendVirustotal))
    if (conversationId) form.append('conversation_id', conversationId)
    return request<FileJob>('/files/analyze', { method: 'POST', body: form })
  },
  fileJob: (id: string) => request<FileJob>(`/files/jobs/${id}`),
  checkFile: (
    payload: { sha256: string; file_name: string; size: number; magic: string },
    conversationId?: string,
  ) =>
    request<FileCheckResponse>('/files/check', {
      method: 'POST',
      body: JSON.stringify({ ...payload, conversation_id: conversationId ?? null }),
    }),
  auditOptions: () => request<{ urlscan: boolean }>('/audit/options'),
  audit: (url: string, allowUrlscan = false) =>
    request<AuditResponse>('/audit', {
      method: 'POST',
      body: JSON.stringify({ url, allow_urlscan: allowUrlscan }),
    }),
  listAudits: () => request<AuditSummary[]>('/audits'),
  getAudit: (id: string) => request<AuditDetail>(`/audits/${id}`),
  deleteAudit: (id: string) => request<void>(`/audits/${id}`, { method: 'DELETE' }),
  labStatus: () => request<LabStatus>('/lab/status'),
  labScan: (target: string, confirmed: boolean, conversationId?: string) =>
    request<LabResponse>('/lab/scan', {
      method: 'POST',
      body: JSON.stringify({ target, confirmed, conversation_id: conversationId ?? null }),
    }),
  listLabScans: () => request<LabSummary[]>('/lab/scans'),
  getLabScan: (id: string) => request<LabDetail>(`/lab/scans/${id}`),
  deleteLabScan: (id: string) => request<void>(`/lab/scans/${id}`, { method: 'DELETE' }),
  engagementStatus: () => request<EngagementStatus>('/engagement/status'),
  runEngagement: (roe: Record<string, unknown>, url: string, confirmed: boolean) =>
    request<EngagementResponse>('/engagement/run', {
      method: 'POST',
      body: JSON.stringify({ roe, url, confirmed }),
    }),
  engagementChat: (
    message: string,
    report: EngagementReport | LabReport | null,
    history: EngagementChatTurn[],
    contextKey?: string,
  ) =>
    request<EngagementChatResponse>('/engagement/chat', {
      method: 'POST',
      body: JSON.stringify({
        message,
        report,
        history,
        context_key: contextKey ?? null,
      }),
    }),
  engagementChatHistory: (contextKey?: string) =>
    request<EngagementChatHistory>(
      `/engagement/chat/history${
        contextKey ? `?context_key=${encodeURIComponent(contextKey)}` : ''
      }`,
    ),
  listEngagementRuns: () => request<EngagementSummary[]>('/engagement/runs'),
  getEngagementRun: (id: string) => request<EngagementDetail>(`/engagement/runs/${id}`),
  deleteEngagementRun: (id: string) =>
    request<void>(`/engagement/runs/${id}`, { method: 'DELETE' }),
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.detail
  if (error instanceof Error) return error.message
  return 'Невідома помилка'
}
