<script setup lang="ts">
import { computed } from 'vue'

import type { Report } from '../api/types'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: Report; title?: string }>()

const heading = computed(() => props.title || 'Результат перевірки')
const failedSources = computed(() => props.report.sources_failed ?? [])
const recommendations = computed(() => props.report.recommendations.slice(0, 3))
const moreRecommendations = computed(() => props.report.recommendations.slice(3))

function printReport(): void {
  window.print()
}
</script>

<template>
  <article class="report-card report-clean" :class="`report-accent-${props.report.risk_level}`">
    <header class="report-head">
      <h2 class="break-all">{{ heading }}</h2>
      <RiskBadge :level="props.report.risk_level" />
    </header>

    <p class="report-summary">{{ props.report.summary }}</p>

    <div v-if="props.report.sources.length || failedSources.length" class="report-sources">
      <span v-for="source in props.report.sources" :key="`ok-${source}`" class="source-tag">
        {{ source }}
      </span>
      <span
        v-for="source in failedSources"
        :key="`fail-${source}`"
        class="source-tag source-tag-fail"
      >
        {{ source }} · недоступний
      </span>
    </div>

    <section v-if="props.report.findings.length" class="report-section">
      <h3>Що знайдено</h3>
      <ul class="finding-list finding-list-clean">
        <li v-for="(finding, index) in props.report.findings" :key="`${finding.signal_id}-${index}`">
          <p>{{ finding.text }}</p>
          <blockquote v-if="finding.quote">«{{ finding.quote }}»</blockquote>
        </li>
      </ul>
    </section>

    <p v-else class="report-empty">Окремих сигналів ризику не виявлено.</p>

    <section v-if="recommendations.length" class="report-section">
      <h3>Що робити</h3>
      <ol class="recommendation-list recommendation-list-clean">
        <li v-for="(recommendation, index) in recommendations" :key="index">
          {{ recommendation }}
        </li>
      </ol>
      <details v-if="moreRecommendations.length" class="report-more">
        <summary>Показати всі поради ({{ props.report.recommendations.length }})</summary>
        <ol class="recommendation-list recommendation-list-clean">
          <li v-for="(recommendation, index) in moreRecommendations" :key="index">
            {{ recommendation }}
          </li>
        </ol>
      </details>
    </section>

    <details class="report-details">
      <summary>Межі перевірки</summary>
      <p class="muted">{{ props.report.limitations }}</p>
    </details>

    <footer class="report-footer">
      <span class="muted small">Не є гарантією повної безпеки.</span>
      <button class="report-print no-print" type="button" @click="printReport">
        Надрукувати
      </button>
    </footer>
  </article>
</template>
