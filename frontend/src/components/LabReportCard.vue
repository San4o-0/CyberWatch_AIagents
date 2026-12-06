<script setup lang="ts">
import type { LabAlert, LabReport, RiskLevel } from '../api/types'
import RiskBadge from './RiskBadge.vue'

defineProps<{ report: LabReport; target?: string }>()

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

function countClass(risk: string): string {
  const level = alertLevel(risk)
  if (level === 'high') return 'fail'
  if (level === 'medium') return 'warn'
  return 'unknown'
}

function formatAlert(alert: LabAlert): string {
  const parts = [alert.name]
  if (alert.parameter) parts.push(`параметр: ${alert.parameter}`)
  if (alert.cwe_id) parts.push(`CWE-${alert.cwe_id}`)
  return parts.join(' · ')
}

function printReport(): void {
  window.print()
}
</script>

<template>
  <article class="report-card lab-report" :class="`report-accent-${report.risk_level}`">
    <header class="report-head">
      <div>
        <p class="eyebrow">Результат lab-скану</p>
        <h2 class="break-all">{{ target || report.target }}</h2>
      </div>
      <RiskBadge :level="report.risk_level" />
    </header>

    <p class="report-summary">{{ report.summary }}</p>

    <div v-if="Object.keys(report.counts).length" class="lab-counts">
      <span
        v-for="(count, risk) in report.counts"
        :key="risk"
        class="audit-count"
        :class="countClass(String(risk))"
      >
        {{ formatRisk(String(risk)) }}: {{ count }}
      </span>
    </div>

    <section class="report-section">
      <h3>Сповіщення ZAP</h3>
      <p v-if="report.alerts.length === 0" class="muted">
        ZAP не повернув сповіщень. Це не гарантує відсутності вразливостей.
      </p>
      <ul v-else class="audit-check-list">
        <li
          v-for="(alert, index) in report.alerts"
          :key="`${alert.plugin_id}-${index}`"
          class="audit-check"
        >
          <RiskBadge :level="alertLevel(alert.risk)" compact />
          <div>
            <strong>{{ formatAlert(alert) }}</strong>
            <span class="source-tag">{{ formatRisk(alert.risk) }}</span>
            <span v-if="alert.confidence" class="source-tag">confidence {{ alert.confidence }}</span>
            <p v-if="alert.url" class="break-all">{{ alert.url }}</p>
            <p v-if="alert.description" class="muted">{{ alert.description }}</p>
            <p v-if="alert.solution" class="muted">Рекомендація: {{ alert.solution }}</p>
          </div>
        </li>
      </ul>
    </section>

    <section class="report-section">
      <h3>Обмеження</h3>
      <p class="muted">{{ report.limitations }}</p>
    </section>

    <footer class="report-footer">
      <div class="sources">
        <span v-for="source in report.sources" :key="source" class="source-tag">{{ source }}</span>
      </div>
      <button class="secondary-button no-print" type="button" @click="printReport">
        Зберегти PDF
      </button>
    </footer>
  </article>
</template>
