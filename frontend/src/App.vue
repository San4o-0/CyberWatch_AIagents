<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { RouterLink, RouterView, useRoute, useRouter } from 'vue-router'

import { api } from './api/client'
import { auth } from './auth'

const router = useRouter()
const route = useRoute()
const isLanding = computed(() => route.name === 'landing' || route.path === '/')
const homeTarget = computed(() => (auth.isAuthenticated.value ? '/chat' : '/'))
const snapshotDate = ref<string | null>(null)

async function loadDataMode(): Promise<void> {
  try {
    const health = await api.health()
    if (health.data_mode === 'snapshot') {
      snapshotDate.value = health.snapshot_captured_at
        ? new Date(health.snapshot_captured_at).toLocaleDateString('uk-UA')
        : 'невідомої дати'
    }
  } catch {
    // Health is informational here; the checks themselves still mark snapshot estimates.
  }
}

async function logout(): Promise<void> {
  await auth.logout()
  await router.push({ name: 'login' })
}

function handleUnauthorized(): void {
  auth.clear()
  void router.push({ name: 'login' })
}

onMounted(() => {
  window.addEventListener('auth:unauthorized', handleUnauthorized)
  void auth.restore()
  void loadDataMode()
})

onUnmounted(() => {
  window.removeEventListener('auth:unauthorized', handleUnauthorized)
})
</script>

<template>
  <div v-if="isLanding" class="page">
    <RouterView />
  </div>
  <div v-else class="app-shell">
    <header class="topbar">
      <RouterLink class="brand" :to="homeTarget">
        <span class="brand-mark" aria-hidden="true">
          <span></span><span></span><span></span><span></span>
        </span>
        <span class="brand-word">Cyber<em>Watch</em></span>
      </RouterLink>
      <nav class="nav">
        <template v-if="auth.isAuthenticated.value">
          <RouterLink to="/chat">Чат</RouterLink>
          <RouterLink to="/audit">Аудит сайту</RouterLink>
          <RouterLink to="/scan">Сканер</RouterLink>
          <RouterLink to="/engagement">Оцінка сайту</RouterLink>
          <RouterLink to="/tips">Поради</RouterLink>
          <RouterLink to="/history">Історія</RouterLink>
          <span class="user-email">{{ auth.state.user?.email }}</span>
          <button class="link-button" type="button" @click="logout">Вийти</button>
        </template>
        <RouterLink v-else to="/login">Вхід</RouterLink>
      </nav>
    </header>
    <p v-if="snapshotDate" class="status-banner status-warn data-mode-banner" role="status">
      <strong>Режим знімка.</strong> Перевірки використовують контрольований набір даних від
      {{ snapshotDate }}, а не поточні відповіді сервісів. Назовні нічого не надсилається.
    </p>
    <main class="page" :class="{ 'page-wide': route.path === '/chat' }">
      <RouterView />
    </main>
    <footer class="footer">
      <p>
        CyberWatch — навчальний проєкт. Перевірки не гарантують виявлення всіх загроз і не
        замінюють поради фахівця.
      </p>
    </footer>
  </div>
</template>
