<script setup lang="ts">
import type { Report } from '../api/types'
import RiskBadge from './RiskBadge.vue'

defineProps<{ report: Report }>()

function printReport(): void {
  window.print()
}
</script>

<template>
  <article class="report-card" :class="`report-accent-${report.risk_level}`">
    <header class="report-head">
      <div>
        <p class="eyebrow">Результат перевірки</p>
        <h2>Звіт CyberWatch</h2>
      </div>
      <RiskBadge :level="report.risk_level" />
    </header>

    <p class="report-summary">{{ report.summary }}</p>

    <section class="report-section">
      <h3>Джерела перевірки</h3>
      <div v-if="report.sources.length || report.sources_failed?.length" class="source-status-list">
        <span
          v-for="source in report.sources"
          :key="`ok-${source}`"
          class="source-status source-ok"
        >
          <span class="source-dot" aria-hidden="true"></span>
          {{ source }}
          <small>відповів</small>
        </span>
        <span
          v-for="source in report.sources_failed ?? []"
          :key="`fail-${source}`"
          class="source-status source-fail"
        >
          <span class="source-dot" aria-hidden="true"></span>
          {{ source }}
          <small>недоступний</small>
        </span>
      </div>
      <p v-else class="muted">Джерела не повернули структурованих даних.</p>
    </section>

    <section class="report-section">
      <h3>Що знайдено</h3>
      <p v-if="report.findings.length === 0" class="muted">
        Окремих сигналів ризику не виявлено. Це не гарантує безпеки.
      </p>
      <ul v-else class="finding-list">
        <li v-for="(finding, index) in report.findings" :key="`${finding.signal_id}-${index}`">
          <p>{{ finding.text }}</p>
          <blockquote v-if="finding.quote">«{{ finding.quote }}»</blockquote>
          <span v-if="finding.source" class="source-tag">{{ finding.source }}</span>
        </li>
      </ul>
    </section>

    <section v-if="report.recommendations.length" class="report-section">
      <h3>Що робити</h3>
      <ol class="recommendation-list">
        <li v-for="(recommendation, index) in report.recommendations" :key="index">
          {{ recommendation }}
        </li>
      </ol>
    </section>

    <section class="report-section">
      <h3>Межі перевірки</h3>
      <p class="muted">{{ report.limitations }}</p>
    </section>

    <footer class="report-footer">
      <span class="muted small">Звіт сформовано CyberWatch. Не є гарантією повної безпеки.</span>
      <button class="secondary-button no-print" type="button" @click="printReport">
        Зберегти PDF / надрукувати
      </button>
    </footer>
  </article>
</template>
