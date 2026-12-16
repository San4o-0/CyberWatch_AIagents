<script setup lang="ts">
import { computed } from 'vue'

import type { AuditCheckStatus, AuditReport } from '../api/types'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: AuditReport; target?: string }>()

const statusLabels: Record<AuditCheckStatus, string> = {
  pass: 'OK',
  warn: 'Увага',
  fail: 'Проблема',
  unknown: 'Невідомо',
}

const categoryLabels: Record<string, string> = {
  headers: 'Заголовки безпеки',
  tls: 'HTTPS і сертифікат',
  dns: 'DNS і пошта',
  domain: 'Домен',
  reputation: 'Репутація',
  privacy: 'Приватність',
  transport: 'Транспорт',
}

const counts = computed(() => {
  const result = { pass: 0, warn: 0, fail: 0, unknown: 0 }
  for (const check of props.report.checks) result[check.status] += 1
  return result
})

const failedChecks = computed(
  () => props.report.checks.filter((check) => check.status === 'fail'),
)

function printReport(): void {
  window.print()
}
</script>

<template>
  <article class="report-card audit-report">
    <header class="report-head">
      <div>
        <p class="eyebrow">Результат аудиту</p>
        <h2 class="break-all">{{ target || 'Аудит сайту' }}</h2>
      </div>
      <RiskBadge :level="report.risk_level" />
    </header>

    <p class="report-summary">{{ report.summary }}</p>

    <div class="audit-counts">
      <span class="audit-count pass">{{ counts.pass }} OK</span>
      <span class="audit-count warn">{{ counts.warn }} увага</span>
      <span class="audit-count fail">{{ counts.fail }} проблем</span>
      <span class="audit-count unknown">{{ counts.unknown }} невідомо</span>
    </div>

    <section class="report-section">
      <h3>Перевірки</h3>
      <ul class="audit-check-list">
        <li v-for="check in report.checks" :key="check.id" class="audit-check">
          <span class="audit-status" :class="`audit-status-${check.status}`">
            {{ statusLabels[check.status] }}
          </span>
          <div>
            <strong>{{ check.title }}</strong>
            <span class="source-tag">{{ categoryLabels[check.category] ?? check.category }}</span>
            <p>{{ check.details }}</p>
          </div>
        </li>
      </ul>
    </section>

    <section v-if="failedChecks.length" class="report-section">
      <h3>Що виправити першим</h3>
      <ol class="recommendation-list">
        <li v-for="check in failedChecks" :key="check.id">
          {{ check.title }} — {{ check.details }}
        </li>
      </ol>
    </section>

    <section v-if="report.privacy.length" class="report-section">
      <h3>Приватність і треті сторони</h3>
      <ul class="audit-list">
        <li v-for="item in report.privacy" :key="item">{{ item }}</li>
      </ul>
    </section>

    <section v-if="report.potential_inputs.length" class="report-section">
      <h3>Потенційні точки входу</h3>
      <p class="muted small">
        Це лише параметри з відкритих даних URLScan. Вони не перевірялися payload-ами.
      </p>
      <ul class="audit-list">
        <li v-for="item in report.potential_inputs" :key="item" class="break-all">{{ item }}</li>
      </ul>
    </section>

    <section v-if="report.recommendations.length" class="report-section">
      <h3>Рекомендації</h3>
      <ol class="recommendation-list">
        <li v-for="(item, index) in report.recommendations" :key="index">{{ item }}</li>
      </ol>
    </section>

    <section class="report-section">
      <h3>Межі перевірки</h3>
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
