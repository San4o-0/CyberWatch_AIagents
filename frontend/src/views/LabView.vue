<script setup lang="ts">
import { onMounted, ref } from 'vue'

import { api, errorMessage } from '../api/client'
import type { LabReport } from '../api/types'
import LabReportCard from '../components/LabReportCard.vue'

const enabled = ref(false)
const targets = ref<string[]>([])
const target = ref('http://juice-shop:3000')
const loading = ref(false)
const error = ref('')
const report = ref<LabReport | null>(null)
const warnings = ref<string[]>([])
const status = ref('')

async function loadStatus(): Promise<void> {
  try {
    const response = await api.labStatus()
    enabled.value = response.enabled
    targets.value = response.targets
    if (response.targets[0]) target.value = response.targets[0]
  } catch (caught) {
    error.value = errorMessage(caught)
  }
}

async function runScan(): Promise<void> {
  if (!target.value.trim() || loading.value) return
  loading.value = true
  error.value = ''
  report.value = null
  warnings.value = []
  status.value = ''
  try {
    const response = await api.labScan(target.value.trim())
    report.value = response.report
    warnings.value = response.warnings
    status.value = response.status
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

onMounted(loadStatus)
</script>

<template>
  <section>
    <header class="page-head">
      <div>
        <p class="eyebrow">Тільки локальна лабораторія</p>
        <h1>Lab-скан ZAP</h1>
        <p class="muted">
          Активний скан лише для Juice Shop у Docker. Публічні сайти та довільні URL
          заблоковані allowlist-ом.
        </p>
      </div>
    </header>

    <div class="lab-warning">
      Це навчальний стенд. SQL injection, XSS та інші активні перевірки виконує ZAP
      лише проти локального Juice Shop. Не використовуйте це для чужих сайтів.
    </div>

    <div v-if="!enabled" class="empty-state">
      <h2>Lab-режим вимкнений</h2>
      <p class="muted">
        Увімкніть у `.env`:
        <code>LAB_MODE=true</code>, <code>LAB_TARGETS=http://juice-shop:3000</code>,
        <code>ZAP_API_URL=http://zap:8080</code>. Потім запустіть:
        <code>docker compose --profile lab up -d juice-shop zap</code>.
      </p>
    </div>

    <template v-else>
      <form class="audit-form" @submit.prevent="runScan">
        <label class="sr-only" for="lab-target">Lab target</label>
        <input
          id="lab-target"
          v-model="target"
          type="text"
          :disabled="loading"
          placeholder="http://juice-shop:3000"
        />
        <button class="primary-button" type="submit" :disabled="loading || !target.trim()">
          {{ loading ? 'ZAP сканує…' : 'Запустити lab-скан' }}
        </button>
      </form>
      <p class="muted small">
        Дозволені цілі: <code v-for="item in targets" :key="item">{{ item }}</code>
      </p>
    </template>

    <p v-if="warnings.length" class="muted small">{{ warnings.join('; ') }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="loading" class="muted">
      ZAP виконує spider та active scan. Це може зайняти до 90 секунд.
    </p>

    <p v-if="status === 'partial' && report" class="error">
      Скан не завершився повністю; результати часткові.
    </p>
    <LabReportCard v-if="report" :report="report" />
  </section>
</template>
