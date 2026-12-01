<script setup lang="ts">
import { RouterLink, RouterView } from 'vue-router'
</script>

<template>
  <header class="topbar">
    <span class="brand">CyberWatch</span>
    <nav>
      <RouterLink to="/">Чат</RouterLink>
      <RouterLink to="/history">Історія</RouterLink>
      <RouterLink to="/login">Вхід</RouterLink>
    </nav>
  </header>
  <main class="page">
    <RouterView />
  </main>
</template>
