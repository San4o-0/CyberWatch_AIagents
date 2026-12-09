<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { api, errorMessage } from '../api/client'
import type { OAuthProviderInfo } from '../api/types'
import { auth } from '../auth'

const router = useRouter()
const route = useRoute()
const mode = ref<'login' | 'register'>('login')
const email = ref('')
const password = ref('')
const loading = ref(false)
const error = ref('')

const isRegister = computed(() => mode.value === 'register')
const title = computed(() => (isRegister.value ? 'Створити акаунт' : 'Увійти в CyberWatch'))

function switchMode(): void {
  mode.value = isRegister.value ? 'login' : 'register'
  error.value = ''
}

function redirectAfterAuth(): void {
  const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/chat'
  void router.push(redirect)
}

async function submit(): Promise<void> {
  error.value = ''
  if (!email.value.trim() || !password.value) {
    error.value = 'Заповніть пошту та пароль.'
    return
  }
  if (isRegister.value && password.value.length < 8) {
    error.value = 'Пароль має містити щонайменше 8 символів.'
    return
  }
  loading.value = true
  try {
    if (isRegister.value) await auth.register(email.value.trim(), password.value)
    else await auth.login(email.value.trim(), password.value)
    redirectAfterAuth()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

const providers = ref<OAuthProviderInfo[]>([])
const demoEnabled = ref(false)

function startOAuth(provider: string): void {
  loading.value = true
  window.location.href = api.oauthStartUrl(provider)
}

async function completeOAuth(): Promise<void> {
  const fragment = new URLSearchParams(window.location.hash.replace(/^#/, ''))
  const token = fragment.get('oauth_token')
  const oauthError = fragment.get('oauth_error')
  if (!token && !oauthError) return
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
  if (oauthError) {
    error.value = oauthError
    return
  }
  loading.value = true
  try {
    await auth.acceptToken(token as string)
    redirectAfterAuth()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

onMounted(async () => {
  await completeOAuth()
  try {
    const options = await api.authOptions()
    providers.value = options.providers
    demoEnabled.value = options.demo_enabled
  } catch {
    providers.value = []
  }
})

async function useDemo(): Promise<void> {
  email.value = 'demo@cyberwatch.com'
  password.value = 'CyberWatch2026!'
  mode.value = 'login'
  await submit()
}
</script>

<template>
  <section class="auth-layout">
    <div class="auth-card">
      <p class="eyebrow">Персональний помічник з кібербезпеки</p>
      <h1>{{ title }}</h1>
      <p class="muted">
        CyberWatch перевіряє посилання, домени, пошту та підозрілі повідомлення. Рівень ризику
        рахує код, а ШІ лише пояснює результат.
      </p>

      <div v-if="providers.length" class="oauth-buttons">
        <button
          v-for="provider in providers"
          :key="provider.id"
          class="secondary-button oauth-button"
          type="button"
          :disabled="loading"
          @click="startOAuth(provider.id)"
        >
          {{ isRegister ? 'Зареєструватися' : 'Продовжити' }} з {{ provider.title }}
        </button>
        <p class="oauth-divider"><span>або поштою</span></p>
      </div>

      <form class="form" @submit.prevent="submit">
        <label class="field">
          <span>Пошта</span>
          <input
            v-model="email"
            type="email"
            autocomplete="email"
            placeholder="you@example.com"
            required
          />
        </label>
        <label class="field">
          <span>Пароль</span>
          <input
            v-model="password"
            type="password"
            :autocomplete="isRegister ? 'new-password' : 'current-password'"
            :placeholder="isRegister ? 'Мінімум 8 символів' : 'Ваш пароль'"
            required
          />
        </label>

        <p v-if="error" class="error" role="alert">{{ error }}</p>

        <button class="primary-button" type="submit" :disabled="loading">
          {{ loading ? 'Зачекайте…' : isRegister ? 'Зареєструватися' : 'Увійти' }}
        </button>
      </form>

      <div class="auth-switch">
        <span>{{ isRegister ? 'Вже є акаунт?' : 'Ще немає акаунта?' }}</span>
        <button class="link-button" type="button" @click="switchMode">
          {{ isRegister ? 'Увійти' : 'Зареєструватися' }}
        </button>
      </div>

      <div v-if="demoEnabled" class="demo-box">
        <strong>Демо-акаунт</strong>
        <span>demo@cyberwatch.com / CyberWatch2026!</span>
        <button class="secondary-button" type="button" :disabled="loading" @click="useDemo">
          Увійти як демо
        </button>
      </div>
    </div>

    <aside class="auth-aside">
      <h2>Що вміє помічник</h2>
      <ul>
        <li>Перевіряє URL у VirusTotal і URLScan, читає наявні звіти.</li>
        <li>Аналізує вік домену, DNS, HTTPS-сертифікат і схожість на бренди.</li>
        <li>Шукає пошту у відомих витоках, не передаючи адресу моделі ШІ.</li>
        <li>Виймає посилання з повідомлення та цитує ознаки маніпуляції.</li>
        <li>Нове сканування — лише після вашої згоди.</li>
      </ul>
      <p class="muted small">
        Не вводьте справжні паролі. Для демонстрації пошти використовуйте тестові адреси
        <code>@hibp-integration-tests.com</code>.
      </p>
    </aside>
  </section>
</template>
