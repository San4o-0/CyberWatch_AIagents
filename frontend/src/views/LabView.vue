<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import { api, errorMessage } from '../api/client'
import type { LabReport, RunStatus } from '../api/types'
import LabReportCard from '../components/LabReportCard.vue'

const enabled = ref(false)
const targets = ref<string[]>([])
const target = ref('http://juice-shop:3000')
const loading = ref(false)
const historyLoading = ref(false)
const error = ref('')
const report = ref<LabReport | null>(null)
const warnings = ref<string[]>([])
const status = ref<RunStatus | ''>('')
const lastScanId = ref<string | null>(null)
const lastScanAt = ref('')

const statusText = computed(() => {
  if (loading.value) return 'ZAP виконує spider та active scan. Це може зайняти до 90 секунд.'
  if (status.value === 'partial') return 'Скан завершився частково: частина перевірок не встигла.'
  if (status.value === 'completed') return 'Скан завершено. Результат збережено в історії.'
  if (status.value === 'failed') return 'Скан не завершився. Перевірте, чи ZAP запущений.'
  return ''
})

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

async function loadLatest(): Promise<void> {
  if (!enabled.value) return
  historyLoading.value = true
  try {
    const scans = await api.listLabScans()
    const latest = scans[0]
    if (!latest) return
    const detail = await api.getLabScan(latest.id)
    report.value = detail.report
    status.value = detail.status
    lastScanId.value = detail.id
    lastScanAt.value = detail.created_at
    target.value = detail.target_display
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    historyLoading.value = false
  }
}

async function runScan(): Promise<void> {
  if (!target.value.trim() || loading.value) return
  loading.value = true
  error.value = ''
  warnings.value = []
  status.value = ''
  try {
    const response = await api.labScan(target.value.trim())
    if (response.report) report.value = response.report
    warnings.value = response.warnings
    status.value = response.status
    lastScanId.value = response.scan_id
    lastScanAt.value = new Date().toISOString()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

function formatDate(value: string): string {
  if (!value) return ''
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? ''
    : date.toLocaleString('uk-UA', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
}

onMounted(async () => {
  await loadStatus()
  await loadLatest()
})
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
      <span class="soft-badge">Навчальний стенд</span>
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
      <div class="lab-status-card">
        <div class="lab-status-main">
          <span class="status-dot status-dot-ok" aria-hidden="true"></span>
          <div>
            <strong>Lab активний</strong>
            <p class="muted small">ZAP доступний, ціль обмежена allowlist-ом.</p>
          </div>
        </div>
        <div class="lab-targets">
          <span class="muted small">Дозволені цілі:</span>
          <code v-for="item in targets" :key="item">{{ item }}</code>
        </div>
      </div>

      <form class="audit-form lab-form" @submit.prevent="runScan">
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

      <div v-if="lastScanId || historyLoading" class="lab-last-scan">
        <span v-if="historyLoading" class="muted small">Завантажую останній скан…</span>
        <template v-else>
          <span class="muted small">Останній скан: {{ formatDate(lastScanAt) }}</span>
          <span class="source-tag">збережено в історії</span>
        </template>
      </div>

      <p v-if="statusText" class="status-banner" :class="status === 'completed' ? 'status-ok' : 'status-warn'">
        {{ statusText }}
      </p>

      <div v-if="warnings.length" class="warning-box">
        <strong>Попередження скану</strong>
        <ul class="warning-list">
          <li v-for="(warning, index) in warnings" :key="index">{{ warning }}</li>
        </ul>
      </div>

      <p v-if="error" class="error" role="alert">{{ error }}</p>

      <p v-if="loading" class="muted">
        ZAP виконує spider та active scan. Не закривайте сторінку.
      </p>

      <LabReportCard v-if="report" :report="report" :target="target" />

      <div v-else-if="!loading && !historyLoading" class="empty-state compact-empty">
        <h2>Ще немає результатів</h2>
        <p class="muted">Запустіть перший скан — результат з’явиться тут і в історії.</p>
      </div>
    </template>
  </section>
</template>
