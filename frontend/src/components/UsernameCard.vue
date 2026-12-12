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

const RU_TLDS = ['.ru', '.su', '.xn--p1ai']
const RU_DOMAINS = [
  'vk.com',
  'vk.company',
  'vkontakte.ru',
  'ok.ru',
  'mail.ru',
  'yandex.ru',
  'yandex.com',
  'yandex.net',
  'ya.ru',
  'livejournal.com',
  'habr.com',
  'avito.com',
  'ozon.com',
  'wildberries.com',
  'sberbank.com',
  'sber.com',
  '2gis.com',
  'userapi.com',
]
const RU_SITES = new Set([
  'vk',
  'vkontakte',
  'вконтакте',
  'ok',
  'одноклассники',
  'mail.ru',
  'mailru',
  'yandex',
  'яндекс',
  'dzen',
  'дзен',
  'rutube',
  'livejournal',
  'habr',
  'avito',
  'ozon',
  'wildberries',
  'sber',
  'sberbank',
  'tinkoff',
  'tbank',
  'alfa',
  'alfabank',
  'gosuslugi',
  'госуслуги',
  'ria',
  'lenta',
  'rbc',
  'kommersant',
  'kinopoisk',
  '2gis',
  'rambler',
  'sferum',
  'yoomoney',
  'vtb',
])

function isRussianSite(account: UsernameAccount): boolean {
  let host = ''
  if (account.url) {
    try {
      host = new URL(account.url).hostname.toLowerCase().replace(/\.$/, '')
    } catch {
      host = ''
    }
  }
  const site = account.site.trim().toLowerCase()
  if (site && RU_SITES.has(site)) return true
  if (!host) return false
  if (RU_TLDS.some((tld) => host.endsWith(tld))) return true
  return RU_DOMAINS.some((domain) => host === domain || host.endsWith(`.${domain}`))
}

const accounts = computed(() =>
  (props.report.accounts ?? []).filter((account) => !isRussianSite(account)),
)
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
      <strong>{{ formatCount(accounts.length) }}</strong>
      <span>{{ accounts.length ? 'публічних акаунтів' : 'акаунтів не знайдено' }}</span>
    </div>
    <p v-if="props.report.account_checked" class="muted small">
      Перевірено {{ formatCount(props.report.account_checked) }} сайтів
      <template v-if="props.report.account_answered">
        · відповіли {{ formatCount(props.report.account_answered) }}
      </template>
    </p>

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
