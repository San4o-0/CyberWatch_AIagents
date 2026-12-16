<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import type { LabAlert, LabReport, RiskLevel } from '../api/types'
import PaginationBar from './PaginationBar.vue'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: LabReport; target?: string }>()

const riskLabels: Record<string, string> = {
  High: 'Високий',
  Medium: 'Середній',
  Low: 'Низький',
  Informational: 'Інформаційний',
}

const riskRank: Record<string, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  unknown: 1,
}

const page = ref(1)
const pageSize = ref(25)
const sortMode = ref<'safe' | 'danger' | 'name'>('safe')
const expanded = ref<Set<string>>(new Set())

const totalAlerts = computed(
  () =>
    props.report.total_alerts ??
    Object.values(props.report.counts).reduce((sum, value) => sum + value, 0),
)
const grouped = computed(() => props.report.total_alerts != null)

const sortedCounts = computed(() =>
  Object.entries(props.report.counts).sort(
    ([left], [right]) =>
      (riskRank[left.toLowerCase()] ?? riskRank.unknown) -
      (riskRank[right.toLowerCase()] ?? riskRank.unknown),
  ),
)

const orderedAlerts = computed(() => {
  const items = props.report.alerts.map((alert, index) => ({
    alert,
    key: `${alert.plugin_id ?? alert.name}-${index}`,
    index,
  }))
  items.sort((left, right) => {
    if (sortMode.value === 'name') {
      return left.alert.name.localeCompare(right.alert.name, 'uk')
    }
    const leftRank = riskRank[left.alert.risk.toLowerCase()] ?? riskRank.unknown
    const rightRank = riskRank[right.alert.risk.toLowerCase()] ?? riskRank.unknown
    const diff = leftRank - rightRank
    if (diff !== 0) return sortMode.value === 'danger' ? -diff : diff
    return left.index - right.index
  })
  return items
})

const totalPages = computed(() => Math.max(1, Math.ceil(orderedAlerts.value.length / pageSize.value)))

const pagedAlerts = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return orderedAlerts.value.slice(start, start + pageSize.value)
})

watch(
  () => [props.report, pageSize.value, sortMode.value],
  () => {
    page.value = 1
    expanded.value = new Set()
  },
)

watch(totalPages, (value) => {
  if (page.value > value) page.value = value
})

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

function toggle(key: string): void {
  const next = new Set(expanded.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  expanded.value = next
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

    <section v-if="report.explanation" class="report-section lab-explanation">
      <h3>
        Що це означає
        <span class="source-tag">
          {{ report.explanation_by === 'model' ? 'пояснення ШІ' : 'автоматичне пояснення' }}
        </span>
      </h3>
      <p style="white-space: pre-line">{{ report.explanation }}</p>
      <p class="muted small no-print">
        <RouterLink :to="{ path: '/chat', query: { prompt: 'Що знайшов ZAP?' } }">
          Обговорити в чаті →
        </RouterLink>
        Наприклад: «Що виправити першим?» або «Як виправити SQL injection?».
      </p>
    </section>

    <div v-if="Object.keys(report.counts).length" class="lab-counts">
      <span
        v-for="[risk, count] in sortedCounts"
        :key="risk"
        class="audit-count"
        :class="countClass(String(risk))"
      >
        {{ formatRisk(String(risk)) }}: {{ count }}
      </span>
    </div>

    <section class="report-section">
      <div class="result-toolbar">
        <div>
          <h3>Сповіщення ZAP</h3>
          <p v-if="grouped && totalAlerts > report.alerts.length" class="muted small">
            ZAP повернув {{ totalAlerts }} сповіщень; однакові згруповано в
            {{ report.alerts.length }} типів проблем.
          </p>
          <p v-else-if="totalAlerts > report.alerts.length" class="muted small">
            ZAP повернув {{ totalAlerts }} сповіщень; у таблиці доступні перші
            {{ report.alerts.length }}.
          </p>
        </div>
        <label v-if="report.alerts.length" class="toolbar-field">
          <span>Сортування</span>
          <select v-model="sortMode">
            <option value="safe">Безпечні → небезпечні</option>
            <option value="danger">Небезпечні → безпечні</option>
            <option value="name">За назвою</option>
          </select>
        </label>
      </div>

      <p v-if="report.alerts.length === 0" class="muted">
        ZAP не повернув сповіщень. Це не гарантує відсутності вразливостей.
      </p>

      <template v-else>
        <div class="alert-table-wrap">
          <table class="alert-table">
            <thead>
              <tr>
                <th>Ризик</th>
                <th>Сповіщення</th>
                <th>URL</th>
                <th><span class="sr-only">Дії</span></th>
              </tr>
            </thead>
            <tbody>
              <template v-for="item in pagedAlerts" :key="item.key">
                <tr class="alert-row">
                  <td>
                    <span
                      v-if="item.alert.risk.toLowerCase() === 'informational'"
                      class="risk-badge risk-info compact"
                    >
                      Інформаційний
                    </span>
                    <RiskBadge v-else :level="alertLevel(item.alert.risk)" compact />
                  </td>
                  <td>
                    <strong>{{ formatAlert(item.alert) }}</strong>
                    <span v-if="(item.alert.count ?? 1) > 1" class="source-tag">
                      ×{{ item.alert.count }}
                    </span>
                    <span v-if="item.alert.confidence" class="source-tag">
                      confidence {{ item.alert.confidence }}
                    </span>
                  </td>
                  <td class="break-all alert-url">
                    <span v-if="item.alert.url">{{ item.alert.url }}</span>
                    <span v-else class="muted">—</span>
                  </td>
                  <td class="alert-actions">
                    <button
                      class="link-button"
                      type="button"
                      :aria-expanded="expanded.has(item.key)"
                      @click="toggle(item.key)"
                    >
                      {{ expanded.has(item.key) ? 'Згорнути' : 'Деталі' }}
                    </button>
                  </td>
                </tr>
                <tr v-if="expanded.has(item.key)" class="alert-details-row">
                  <td colspan="4">
                    <p v-if="item.alert.description">
                      {{ item.alert.description }}
                    </p>
                    <p v-if="item.alert.solution" class="muted">
                      Рекомендація: {{ item.alert.solution }}
                    </p>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>

        <PaginationBar
          v-model:page="page"
          v-model:page-size="pageSize"
          :total-pages="totalPages"
          :total="report.alerts.length"
          :page-sizes="[10, 25, 50, 100]"
          item-label="сповіщень"
        />
      </template>
    </section>

    <section class="report-section">
      <h3>Обмеження</h3>
      <p class="muted">{{ report.limitations }}</p>
    </section>

    <footer class="report-footer">
      <div class="sources">
        <span v-for="source in report.sources" :key="source" class="source-tag">{{ source }}</span>
      </div>
      <button class="secondary-button report-pdf no-print" type="button" @click="printReport">
        Зберегти PDF
      </button>
    </footer>
  </article>
</template>
