<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue'
import { RouterLink, RouterView, useRouter } from 'vue-router'

import { auth } from './auth'

const router = useRouter()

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
})

onUnmounted(() => {
  window.removeEventListener('auth:unauthorized', handleUnauthorized)
})
</script>

<template>
  <header class="topbar">
    <RouterLink class="brand" to="/">CyberWatch</RouterLink>
    <nav class="nav">
      <template v-if="auth.isAuthenticated.value">
        <RouterLink to="/">Чат</RouterLink>
        <RouterLink to="/audit">Аудит сайту</RouterLink>
        <RouterLink to="/lab">Lab</RouterLink>
        <RouterLink to="/history">Історія</RouterLink>
        <span class="user-email">{{ auth.state.user?.email }}</span>
        <button class="link-button" type="button" @click="logout">Вийти</button>
      </template>
      <RouterLink v-else to="/login">Вхід</RouterLink>
    </nav>
  </header>
  <main class="page">
    <RouterView />
  </main>
  <footer class="footer">
    <p>
      CyberWatch — навчальний проєкт. Перевірки не гарантують виявлення всіх загроз і не
      замінюють поради фахівця.
    </p>
  </footer>
</template>
