<script setup lang="ts">
import { computed } from 'vue'

import type { Report, UsernameAccount } from '../api/types'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: Report; target?: string }>()

const accounts = computed(() => props.report.accounts ?? [])
const recommendations = computed(() => props.report.recommendations.slice(0, 3))
const failedSources = computed(() => props.report.sources_failed ?? [])

function formatCount(value: number | null | undefined): string {
  if (typeof value !== 'number') return '—'
  return value.toLocaleString('uk-UA')
}

function safeUrl(value: string | null): string | null {
  if (!value) return null
  try {
    const url = new URL(value)
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.toString() : null
  } catch {
    return null
  }
}

function printReport(): void {
  window.print()
}

function accountLabel(account: UsernameAccount): string {
  return account.site
}
</script>

<template>
  <article class="report-card report-clean" :class="`report-accent-${props.report.risk_level}`">
    <header class="report-head">
      <div>
        <p class="eyebrow">Публічні акаунти · {{ props.report.account_source || 'Maigret' }}</p>
        <h2 class="break-all">{{ props.target || 'Результат перевірки нікнейма' }}</h2>
      </div>
      <RiskBadge :level="props.report.risk_level" />
    </header>

    <p class="report-summary">{{ props.report.summary }}</p>

    <div class="report-metric">
      <strong>{{ formatCount(props.report.account_count ?? accounts.length) }}</strong>
      <span>{{ accounts.length ? 'публічних акаунтів' : 'акаунтів не знайдено' }}</span>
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

    <section v-if="accounts.length" class="report-section">
      <h3>Знайдені профілі</h3>
      <ul class="profile-grid">
        <li v-for="(account, index) in accounts" :key="`${account.site}-${index}`">
          <span>{{ accountLabel(account) }}</span>
          <a
            v-if="safeUrl(account.url)"
            :href="safeUrl(account.url) ?? undefined"
            target="_blank"
            rel="noopener noreferrer nofollow"
          >
            Відкрити ↗
          </a>
        </li>
      </ul>
    </section>

    <p v-else class="report-empty">
      На перевірених сайтах нікнейм не знайдено. Це не гарантує, що акаунтів немає.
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
