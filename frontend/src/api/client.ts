import type { ChatResponse, CheckSummary } from './types'

const BASE = '/api'

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${BASE}${path}`, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...init.headers },
  })
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`)
  }
  return response.json() as Promise<T>
}

export const api = {
  chat: (message: string) =>
    request<ChatResponse>('/chat', { method: 'POST', body: JSON.stringify({ message }) }),
  confirmAction: (id: string) => request<ChatResponse>(`/actions/${id}/confirm`, { method: 'POST' }),
  cancelAction: (id: string) => request<void>(`/actions/${id}/cancel`, { method: 'POST' }),
  listChecks: () => request<CheckSummary[]>('/checks'),
}
