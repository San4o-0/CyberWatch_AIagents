<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import type { BreachItem, Report } from '../api/types'
import PaginationBar from './PaginationBar.vue'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: Report; target?: string }>()

type SortMode = 'newest' | 'oldest' | 'name' | 'largest' | 'verified'

const search = ref('')
const sortMode = ref<SortMode>('newest')
const verifiedOnly = ref(false)
const page = ref(1)
const pageSize = ref(10)

const recommendations = computed(() => props.report.recommendations.slice(0, 3))
const failedSources = computed(() => props.report.sources_failed ?? [])
const domainFindings = computed(() =>
  props.report.findings.filter((finding) => finding.signal_id !== 'email_breaches'),
)

const filteredBreaches = computed(() => {
  const query = search.value.trim().toLowerCase()
  const items = props.report.breaches.filter((item) => {
    if (verifiedOnly.value && !item.is_verified) return false
    if (!query) return true
    const haystack = [
      item.name,
      item.title,
      item.domain,
      ...item.data_classes,
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return haystack.includes(query)
  })

  items.sort((left, right) => {
    if (sortMode.value === 'name') {
      return (left.name || left.title || '').localeCompare(right.name || right.title || '', 'uk')
    }
    if (sortMode.value === 'largest') {
      return (right.pwn_count ?? 0) - (left.pwn_count ?? 0)
    }
    if (sortMode.value === 'verified') {
      const diff = Number(Boolean(right.is_verified)) - Number(Boolean(left.is_verified))
      if (diff !== 0) return diff
    }
    const leftYear = breachYear(left)
    const rightYear = breachYear(right)
    return sortMode.value === 'oldest' ? leftYear - rightYear : rightYear - leftYear
  })
  return items
})

const totalPages = computed(() =>
  Math.max(1, Math.ceil(filteredBreaches.value.length / pageSize.value)),
)

const pagedBreaches = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return filteredBreaches.value.slice(start, start + pageSize.value)
})

watch(
  () => [props.report, search.value, sortMode.value, verifiedOnly.value, pageSize.value],
  () => {
    page.value = 1
  },
)

watch(totalPages, (value) => {
  if (page.value > value) page.value = value
})

function breachYear(item: BreachItem): number {
  const match = String(item.breach_date ?? '').match(/\d{4}/)
  return match ? Number(match[0]) : 0
}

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

function visibleClasses(item: BreachItem): string[] {
  return item.data_classes.slice(0, 6)
}

function hiddenClassCount(item: BreachItem): number {
  return Math.max(0, item.data_classes.length - 6)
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
      <div class="result-toolbar breach-toolbar">
        <label class="toolbar-search">
          <span class="sr-only">Пошук витоків</span>
          <input
            v-model="search"
            type="search"
            placeholder="Пошук за сервісом або типом даних…"
          />
        </label>
        <label class="toolbar-field">
          <span>Сортування</span>
          <select v-model="sortMode">
            <option value="newest">Найновіші</option>
            <option value="oldest">Найстаріші</option>
            <option value="largest">Найбільші витоки</option>
            <option value="verified">Спочатку верифіковані</option>
            <option value="name">За назвою</option>
          </select>
        </label>
        <label class="toolbar-check">
          <input v-model="verifiedOnly" type="checkbox" />
          <span>Лише верифіковані</span>
        </label>
      </div>

      <p class="muted small breach-result-count">
        Знайдено {{ filteredBreaches.length }} із {{ props.report.breaches.length }} витоків
      </p>

      <ul v-if="pagedBreaches.length" class="breach-list">
        <li
          v-for="(item, index) in pagedBreaches"
          :key="`${item.name}-${item.breach_date}-${index}`"
          class="breach-row"
        >
          <div class="breach-row-head">
            <strong>{{ item.name || item.title || 'Невідомий сервіс' }}</strong>
            <span v-if="item.breach_date" class="breach-date">{{ item.breach_date }}</span>
          </div>
          <div v-if="item.data_classes.length" class="breach-data-chips">
            <span v-for="dataClass in visibleClasses(item)" :key="dataClass">{{ dataClass }}</span>
            <span v-if="hiddenClassCount(item)" class="breach-chip-more">
              +{{ hiddenClassCount(item) }}
            </span>
          </div>
          <div v-if="breachFlags(item).length" class="breach-flags">
            <span v-for="flag in breachFlags(item)" :key="flag">{{ flag }}</span>
          </div>
        </li>
      </ul>

      <p v-else class="muted">За цим фільтром нічого не знайдено.</p>

      <PaginationBar
        v-model:page="page"
        v-model:page-size="pageSize"
        :total-pages="totalPages"
        :total="filteredBreaches.length"
        :page-sizes="[10, 25, 50]"
        item-label="витоків"
      />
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
