<script setup lang="ts">
import { onMounted, ref } from 'vue'

import { api, errorMessage } from '../api/client'
import type { LabAlert, LabReport, RiskLevel } from '../api/types'
import RiskBadge from '../components/RiskBadge.vue'

const enabled = ref(false)
const targets = ref<string[]>([])
const target = ref('http://juice-shop:3000')
const loading = ref(false)
const error = ref('')
const report = ref<LabReport | null>(null)
const warnings = ref<string[]>([])
const status = ref('')

const riskLabels: Record<string, string> = {
  High: 'Високий',
  Medium: 'Середній',
  Low: 'Низький',
  Informational: 'Інформаційний',
}

function alertLevel(risk: string): RiskLevel {
  const value = risk.toLowerCase()
  if (value === 'high') return 'high'
  if (value === 'medium') return 'medium'
  if (value === 'low') return 'low'
  return 'unknown'
}

function formatRisk(risk: string): string {
  return riskLabels[risk] ?? risk
}

function formatAlert(alert: LabAlert): string {
  const parts = [alert.name]
  if (alert.parameter) parts.push(`параметр: ${alert.parameter}`)
  if (alert.cwe_id) parts.push(`CWE-${alert.cwe_id}`)
  return parts.join(' · ')
}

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
      <p v-if="warnings.length" class="muted small">{{ warnings.join('; ') }}</p>
    </template>

    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="loading" class="muted">
      ZAP виконує spider та active scan. Це може зайняти до 90 секунд.
    </p>

    <article v-if="report" class="report-card lab-report">
      <header class="report-head">
        <div>
          <p class="eyebrow">Результат lab-скану</p>
          <h2 class="break-all">{{ report.target }}</h2>
        </div>
        <RiskBadge :level="report.risk_level" />
      </header>
      <p class="report-summary">{{ report.summary }}</p>
      <p v-if="status === 'partial'" class="error">
        Скан не завершився повністю; результати часткові.
      </p>

      <section class="report-section">
        <h3>Сповіщення ZAP</h3>
        <p v-if="report.alerts.length === 0" class="muted">
          ZAP не повернув сповіщень. Це не гарантує відсутності вразливостей.
        </p>
        <ul v-else class="audit-check-list">
          <li v-for="(alert, index) in report.alerts" :key="`${alert.plugin_id}-${index}`" class="audit-check">
            <RiskBadge :level="alertLevel(alert.risk)" compact />
            <div>
              <strong>{{ formatAlert(alert) }}</strong>
              <span class="source-tag">{{ formatRisk(alert.risk) }}</span>
              <span v-if="alert.confidence" class="source-tag">confidence {{ alert.confidence }}</span>
              <p v-if="alert.url" class="break-all">{{ alert.url }}</p>
              <p v-if="alert.solution" class="muted">{{ alert.solution }}</p>
            </div>
          </li>
        </ul>
      </section>

      <section class="report-section">
        <h3>Обмеження</h3>
        <p class="muted">{{ report.limitations }}</p>
      </section>
    </article>
  </section>
</template>
