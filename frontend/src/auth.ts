import { computed, reactive } from 'vue'

import { api, TOKEN_KEY, errorMessage } from './api/client'
import type { TokenResponse, User } from './api/types'

const USER_KEY = 'cyberwatch_user'

function readUser(): User | null {
  const raw = localStorage.getItem(USER_KEY)
  if (!raw) return null
  try {
    return JSON.parse(raw) as User
  } catch {
    return null
  }
}

const state = reactive<{ token: string | null; user: User | null }>({
  token: localStorage.getItem(TOKEN_KEY),
  user: readUser(),
})

function persist(token: string | null, user: User | null): void {
  state.token = token
  state.user = user
  if (token) localStorage.setItem(TOKEN_KEY, token)
  else localStorage.removeItem(TOKEN_KEY)
  if (user) localStorage.setItem(USER_KEY, JSON.stringify(user))
  else localStorage.removeItem(USER_KEY)
}

export const auth = {
  state,
  isAuthenticated: computed(() => Boolean(state.token)),
  setSession(response: TokenResponse): void {
    persist(response.access_token, response.user)
  },
  clear(): void {
    persist(null, null)
  },
  async login(email: string, password: string): Promise<void> {
    const response = await api.login(email, password)
    persist(response.access_token, response.user)
  },
  async register(email: string, password: string): Promise<void> {
    const response = await api.register(email, password)
    persist(response.access_token, response.user)
  },
  async logout(): Promise<void> {
    try {
      await api.logout()
    } catch {
      // The token is stateless; clear it locally even if the request fails.
    } finally {
      persist(null, null)
    }
  },
  async acceptToken(token: string): Promise<void> {
    persist(token, null)
    try {
      const user = await api.me()
      persist(token, user)
    } catch (caught) {
      persist(null, null)
      throw caught
    }
  },
  async restore(): Promise<void> {
    if (!state.token) return
    try {
      const user = (await api.me()) as User
      persist(state.token, user)
    } catch {
      persist(null, null)
    }
  },
}

export { errorMessage }
