<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import type { Report, UsernameAccount } from '../api/types'
import PaginationBar from './PaginationBar.vue'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: Report; target?: string }>()

type SortMode = 'rank' | 'name' | 'tags'

const search = ref('')
const sortMode = ref<SortMode>('rank')
const page = ref(1)
const pageSize = ref(12)

const accounts = computed(() => props.report.accounts ?? [])
const unresolved = computed(() => props.report.username_unresolved ?? [])
const recommendations = computed(() => props.report.recommendations.slice(0, 3))
const failedSources = computed(() => props.report.sources_failed ?? [])

const filteredAccounts = computed(() => {
  const query = search.value.trim().toLowerCase()
  const items = accounts.value.filter((account) => {
    if (!query) return true
    const haystack = [account.site, account.url ?? '', ...account.tags].join(' ').toLowerCase()
    return haystack.includes(query)
  })

  items.sort((left, right) => {
    if (sortMode.value === 'name') {
      return left.site.localeCompare(right.site, 'uk')
    }
    if (sortMode.value === 'tags') {
      const leftTag = left.tags[0] ?? ''
      const rightTag = right.tags[0] ?? ''
      return leftTag.localeCompare(rightTag, 'uk') || left.site.localeCompare(right.site, 'uk')
    }
    const leftRank = left.rank ?? Number.MAX_SAFE_INTEGER
    const rightRank = right.rank ?? Number.MAX_SAFE_INTEGER
    return leftRank - rightRank || left.site.localeCompare(right.site, 'uk')
  })
  return items
})

const totalPages = computed(() =>
  Math.max(1, Math.ceil(filteredAccounts.value.length / pageSize.value)),
)

const pagedAccounts = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return filteredAccounts.value.slice(start, start + pageSize.value)
})

watch(
  () => [props.report, search.value, sortMode.value, pageSize.value],
  () => {
    page.value = 1
  },
)

watch(totalPages, (value) => {
  if (page.value > value) page.value = value
})

function formatCount(value: number | null | undefined): string {
  if (typeof value !== 'number') return '—'
  return value.toLocaleString('uk-UA')
}

function unresolvedLabel(status: string | null): string {
  const value = (status ?? '').toLowerCase()
  if (!value) return 'немає відповіді'
  if (value.includes('login')) return 'потрібен вхід у мережу'
  if (value.includes('rate')) return 'тимчасове обмеження запитів'
  if (value.includes('captcha')) return 'CAPTCHA'
  if (value.includes('notfound') || value.includes('not found')) return 'не знайдено'
  if (value.includes('unknown')) return 'не вдалося визначити'
  if (value.includes('illegal')) return 'некоректний нікнейм'
  return status ?? 'невідомо'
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
      <div class="result-toolbar">
        <label class="toolbar-search">
          <span class="sr-only">Пошук акаунтів</span>
          <input v-model="search" type="search" placeholder="Пошук за мережею або тегом…" />
        </label>
        <label class="toolbar-field">
          <span>Сортування</span>
          <select v-model="sortMode">
            <option value="rank">За популярністю</option>
            <option value="name">За назвою</option>
            <option value="tags">За категорією</option>
          </select>
        </label>
      </div>

      <p class="muted small">
        Знайдено {{ filteredAccounts.length }} із {{ accounts.length }} профілів. Instagram,
        TikTok та інші великі мережі часто блокують автоматичні перевірки — якщо їх немає у
        списку, це не означає, що акаунта не існує.
      </p>

      <ul v-if="pagedAccounts.length" class="profile-grid">
        <li v-for="account in pagedAccounts" :key="`${account.site}-${account.url}`">
          <span>
            {{ account.site }}
            <small v-if="account.tags.length" class="profile-tags">
              {{ account.tags.slice(0, 3).join(' · ') }}
            </small>
          </span>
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

      <p v-else class="muted">За цим фільтром нічого не знайдено.</p>

      <PaginationBar
        v-model:page="page"
        v-model:page-size="pageSize"
        :total-pages="totalPages"
        :total="filteredAccounts.length"
        :page-sizes="[12, 24, 48]"
        item-label="профілів"
      />
    </section>

    <section v-if="unresolved.length" class="report-section">
      <h3>Не вдалося перевірити</h3>
      <p class="muted small">
        Ці мережі не дали однозначної відповіді. Це не означає, що акаунта там немає —
        найчастіше вони просто блокують автоматичні запити.
      </p>
      <ul class="unresolved-list">
        <li v-for="item in unresolved" :key="item.site">
          <strong>{{ item.site }}</strong>
          <span>{{ unresolvedLabel(item.status) }}</span>
        </li>
      </ul>
    </section>

    <p v-if="!accounts.length" class="report-empty">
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
