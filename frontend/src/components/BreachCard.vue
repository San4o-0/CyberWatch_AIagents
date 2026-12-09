<script setup lang="ts">
import { computed } from 'vue'

import type { BreachItem, Report } from '../api/types'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: Report; target?: string }>()

const recommendations = computed(() => props.report.recommendations.slice(0, 3))
const failedSources = computed(() => props.report.sources_failed ?? [])
const domainFindings = computed(() =>
  props.report.findings.filter((finding) => finding.signal_id !== 'email_breaches'),
)

function formatCount(value: number | null | undefined): string {
  if (typeof value !== 'number') return '—'
  return value.toLocaleString('uk-UA')
}

function breachFlags(item: BreachItem): string[] {
  const flags: string[] = []
  if (item.is_verified) flags.push('верифікований')
  if (item.is_sensitive) flags.push('чутливий')
  if (item.is_spam_list) flags.push('спам-список')
  return flags
}

function printReport(): void {
  window.print()
}
</script>

<template>
  <article class="report-card report-clean" :class="`report-accent-${props.report.risk_level}`">
    <header class="report-head">
      <div>
        <p class="eyebrow">Витоки пошти · {{ props.report.breach_source || 'перевірка витоків' }}</p>
        <h2 class="break-all">{{ props.target || 'Результат перевірки пошти' }}</h2>
      </div>
      <RiskBadge :level="props.report.risk_level" />
    </header>

    <p class="report-summary">{{ props.report.summary }}</p>

    <div class="report-metric">
      <strong>{{ formatCount(props.report.breach_count ?? props.report.breaches.length) }}</strong>
      <span>{{ props.report.breaches.length ? 'знайдених витоків' : 'витоків не знайдено' }}</span>
    </div>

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

    <section v-if="domainFindings.length" class="report-section">
      <h3>Адреса пошти</h3>
      <ul class="finding-list">
        <li v-for="(finding, index) in domainFindings" :key="`${finding.signal_id}-${index}`">
          {{ finding.text }}
        </li>
      </ul>
    </section>

    <section v-if="props.report.breaches.length" class="report-section">
      <h3>Відомі витоки</h3>
      <ul class="breach-list">
        <li
          v-for="(item, index) in props.report.breaches"
          :key="`${item.name}-${item.breach_date}-${index}`"
          class="breach-row"
        >
          <div class="breach-row-head">
            <strong>{{ item.name || item.title || 'Невідомий сервіс' }}</strong>
            <span v-if="item.breach_date" class="breach-date">{{ item.breach_date }}</span>
          </div>
          <p v-if="item.data_classes.length" class="breach-data">
            {{ item.data_classes.join(', ') }}
          </p>
          <div v-if="breachFlags(item).length" class="breach-flags">
            <span v-for="flag in breachFlags(item)" :key="flag">{{ flag }}</span>
          </div>
        </li>
      </ul>
    </section>

    <p v-else class="report-empty">
      Цю пошту не знайдено у відомих витоках. Це не гарантує, що акаунт ніколи не був
      скомпрометований.
    </p>

    <section v-if="recommendations.length" class="report-section">
      <h3>Що робити</h3>
      <ol class="recommendation-list recommendation-list-clean">
        <li v-for="(recommendation, index) in recommendations" :key="index">
          {{ recommendation }}
        </li>
      </ol>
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
