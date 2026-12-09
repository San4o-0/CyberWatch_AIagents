<script setup lang="ts">
import { computed } from 'vue'

import type { BreachItem, Report } from '../api/types'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: Report; target?: string }>()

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
  <article class="report-card" :class="`report-accent-${props.report.risk_level}`">
    <header class="report-head">
      <div>
        <p class="eyebrow">Витоки пошти · {{ props.report.breach_source || 'перевірка витоків' }}</p>
        <h2 class="break-all">{{ props.target || 'Результат перевірки пошти' }}</h2>
      </div>
      <RiskBadge :level="props.report.risk_level" />
    </header>

    <p class="report-summary">{{ props.report.summary }}</p>

    <div class="lab-counts">
      <span class="audit-count" :class="props.report.breaches.length ? 'warn' : 'pass'">
        Знайдено витоків: {{ formatCount(props.report.breach_count ?? props.report.breaches.length) }}
      </span>
      <span class="source-tag">{{ props.report.breach_source || 'перевірка витоків' }}</span>
    </div>

    <section v-if="domainFindings.length" class="report-section">
      <h3>Адреса пошти</h3>
      <ul class="finding-list">
        <li v-for="(finding, index) in domainFindings" :key="`${finding.signal_id}-${index}`">
          {{ finding.text }}
        </li>
      </ul>
    </section>

    <section class="report-section">
      <h3>Відомі витоки</h3>
      <p v-if="props.report.breaches.length === 0" class="muted">
        Цю пошту не знайдено у відомих витоках. Це не гарантує, що акаунт ніколи не був
        скомпрометований.
      </p>
      <ul v-else class="audit-check-list">
        <li
          v-for="(item, index) in props.report.breaches"
          :key="`${item.name}-${item.breach_date}-${index}`"
          class="breach-item"
        >
          <strong>{{ item.name || item.title || 'Невідомий сервіс' }}</strong>
          <div class="breach-meta">
            <span v-if="item.breach_date" class="source-tag">{{ item.breach_date }}</span>
            <span v-if="item.domain" class="source-tag">{{ item.domain }}</span>
            <span v-if="item.pwn_count !== null" class="source-tag">
              записів: {{ formatCount(item.pwn_count) }}
            </span>
            <span v-for="flag in breachFlags(item)" :key="flag" class="source-tag">{{ flag }}</span>
          </div>
          <div v-if="item.data_classes.length" class="breach-tags">
            <span v-for="dataClass in item.data_classes" :key="dataClass" class="source-tag">
              {{ dataClass }}
            </span>
          </div>
        </li>
      </ul>
    </section>

    <section v-if="props.report.recommendations.length" class="report-section">
      <h3>Що робити</h3>
      <ol class="recommendation-list">
        <li v-for="(recommendation, index) in props.report.recommendations" :key="index">
          {{ recommendation }}
        </li>
      </ol>
    </section>

    <section class="report-section">
      <h3>Межі перевірки</h3>
      <p class="muted">{{ props.report.limitations }}</p>
    </section>

    <footer class="report-footer">
      <div class="sources">
        <span v-for="source in props.report.sources" :key="source" class="source-tag">{{ source }}</span>
      </div>
      <button class="secondary-button no-print" type="button" @click="printReport">
        Зберегти PDF
      </button>
    </footer>
  </article>
</template>
