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

const dataClassLabels: Record<string, string> = {
  'email addresses': 'Пошта',
  passwords: 'Пароль',
  usernames: 'Логін',
  names: "Ім'я",
  'phone numbers': 'Телефон',
  'physical addresses': 'Адреса',
  'dates of birth': 'Дата народження',
  'ip addresses': 'IP-адреса',
  'security questions and answers': 'Контрольне запитання',
  'credit cards': 'Банківська картка',
  'bank account numbers': 'Номер рахунку',
  'social media profiles': 'Соцмережа',
  'job titles': 'Посада',
  employers: 'Роботодавець',
  genders: 'Стать',
  'geographic locations': 'Місцезнаходження',
  purchases: 'Покупка',
  'subscription data': 'Підписка',
  'auth tokens': 'Токен',
  'password hints': 'Підказка до пароля',
  'device information': 'Дані пристрою',
  'browser user agent details': 'Дані браузера',
  'spoken languages': 'Мова',
  'website activity': 'Активність на сайті',
  'financial transactions': 'Фінансова операція',
  'education levels': 'Освіта',
  'marital statuses': 'Сімейний стан',
  ages: 'Вік',
  nationalities: 'Громадянство',
  'passport numbers': 'Паспорт',
  'national id numbers': 'Ідентифікаційний номер',
  'tax records': 'Податкові дані',
  'insurance records': 'Страхові дані',
  'medical records': 'Медичні дані',
  'biometric data': 'Біометрія',
  'chat logs': 'Лог чату',
  'private messages': 'Приватне повідомлення',
  photos: 'Фото',
  videos: 'Відео',
  'audio recordings': 'Аудіозапис',
  documents: 'Документ',
  'calendar events': 'Календар',
  contacts: 'Контакт',
  ssn: 'Номер соцстрахування',
  titles: 'Посада',
  'vehicle registration numbers': 'Номер авто',
  'vehicle identification numbers': 'VIN',
  'browser user agents': 'Дані браузера',
  'partial credit card data': 'Часткові дані картки',
  'credit card cvv': 'CVV картки',
  'account balances': 'Баланс рахунку',
  'income levels': 'Дохід',
  'religious beliefs': 'Релігія',
  'sexual orientations': 'Орієнтація',
  'political views': 'Політичні погляди',
  'health insurance information': 'Медична страховка',
  'drug prescriptions': 'Рецепт',
  'lab results': 'Аналіз',
  'fitness data': 'Фітнес-дані',
  'travel records': 'Поїздка',
  'flight information': 'Дані рейсу',
  'hotel stays': 'Готель',
  'loyalty program data': 'Програма лояльності',
  'purchase history': 'Історія покупок',
  'survey responses': 'Відповідь на опитування',
  'device identifiers': 'Ідентифікатор пристрою',
  'mac addresses': 'MAC-адреса',
  'imei numbers': 'IMEI',
  'call logs': 'Журнал дзвінків',
  'sms messages': 'SMS',
}

function dataClassLabel(value: string): string {
  return dataClassLabels[value.trim().toLowerCase()] ?? value
}

const classSummary = computed(() => {
  const counts = new Map<string, number>()
  for (const item of props.report.breaches) {
    for (const dataClass of item.data_classes) {
      const label = dataClassLabel(dataClass)
      counts.set(label, (counts.get(label) ?? 0) + 1)
    }
  }
  return [...counts.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((left, right) => right.count - left.count || left.label.localeCompare(right.label, 'uk'))
    .slice(0, 6)
})

function safeHttpUrl(value: string | null | undefined): string | null {
  if (!value) return null
  try {
    const url = new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`)
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.toString() : null
  } catch {
    return null
  }
}

function breachActions(item: BreachItem): string[] {
  const classes = item.data_classes.join(' ').toLowerCase()
  const actions: string[] = []
  if (/(password|credential|auth token|security question|password hint)/.test(classes)) {
    actions.push('Змініть пароль на цьому сервісі та всюди, де він повторюється.')
  }
  if (/(email address)/.test(classes)) {
    actions.push('Очікуйте фішингові листи на цю адресу — перевіряйте відправника.')
  }
  if (/(phone number)/.test(classes)) {
    actions.push('Очікуйте SMS-спам або дзвінки; не повідомляйте коди.')
  }
  if (/(credit card|bank account|financial|payment)/.test(classes)) {
    actions.push('Перевірте банківські операції та заблокуйте картку за підозри.')
  }
  if (/(physical address|passport|national id)/.test(classes)) {
    actions.push('Не публікуйте адресу чи документи; стежте за соціальною інженерією.')
  }
  if (!actions.length) {
    actions.push('Перевірте, чи користуєтесь ви цим сервісом, і змініть пароль, якщо так.')
  }
  return actions.slice(0, 3)
}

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
      ...item.data_classes.map(dataClassLabel),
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
  if (item.is_malware) flags.push('malware')
  if (item.is_fabricated) flags.push('вигаданий')
  if (item.is_retired) flags.push('закритий')
  return flags
}

function visibleClasses(item: BreachItem): string[] {
  return item.data_classes.slice(0, 8)
}

function hiddenClassCount(item: BreachItem): number {
  return Math.max(0, item.data_classes.length - 8)
}

function hasPasswordClass(item: BreachItem): boolean {
  return item.data_classes.some((value) => value.toLowerCase().includes('password'))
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

    <section v-if="classSummary.length" class="report-section">
      <h3>Що саме було у витоках</h3>
      <div class="breach-data-chips class-summary">
        <span v-for="entry in classSummary" :key="entry.label">
          {{ entry.label }} · {{ entry.count }}
        </span>
      </div>
      <p class="muted small">
        Джерела повертають категорії даних, а не конкретні значення; цифра — у скількох
        показаних витоках цей тип зустрівся. Справжні паролі не показуються — лише факт
        їхнього витоку.
      </p>
    </section>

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
      <p
        v-if="props.report.breach_count && props.report.breach_count > props.report.breaches.length"
        class="muted small"
      >
        Показано перші {{ props.report.breaches.length }} із
        {{ formatCount(props.report.breach_count) }} витоків.
      </p>

      <ul v-if="pagedBreaches.length" class="breach-list">
        <li
          v-for="(item, index) in pagedBreaches"
          :key="`${item.name}-${item.breach_date}-${index}`"
          class="breach-row"
        >
          <div class="breach-row-head">
            <div>
              <strong>{{ item.title || item.name || 'Невідомий сервіс' }}</strong>
              <a
                v-if="safeHttpUrl(item.domain)"
                class="breach-domain"
                :href="safeHttpUrl(item.domain) ?? undefined"
                target="_blank"
                rel="noopener noreferrer nofollow"
              >
                {{ item.domain }} ↗
              </a>
              <span v-else-if="item.domain" class="breach-domain muted">{{ item.domain }}</span>
            </div>
            <span v-if="item.breach_date" class="breach-date">{{ item.breach_date }}</span>
          </div>

          <div class="breach-meta">
            <span v-if="item.pwn_count">Постраждало: {{ formatCount(item.pwn_count) }}</span>
            <span v-if="item.added_date">Додано: {{ item.added_date }}</span>
            <span v-if="item.industry">{{ item.industry }}</span>
          </div>

          <p v-if="item.data_classes.length" class="breach-data-label">Що було у витоку:</p>
          <div v-if="item.data_classes.length" class="breach-data-chips">
            <span v-for="dataClass in visibleClasses(item)" :key="dataClass">
              {{ dataClassLabel(dataClass) }}
            </span>
            <span v-if="hiddenClassCount(item)" class="breach-chip-more">
              +{{ hiddenClassCount(item) }}
            </span>
          </div>
          <div v-if="breachFlags(item).length" class="breach-flags">
            <span v-for="flag in breachFlags(item)" :key="flag">{{ flag }}</span>
          </div>

          <ul class="breach-actions">
            <li v-for="action in breachActions(item)" :key="action">{{ action }}</li>
          </ul>

          <p v-if="hasPasswordClass(item)" class="muted small breach-password-note">
            Сам пароль не показується. Якщо він був у витоку — змініть його та не повторюйте
            на інших сайтах.
          </p>

          <details
            v-if="item.description || item.attribution || safeHttpUrl(item.disclosure_url)"
            class="breach-details"
          >
            <summary>Деталі витоку</summary>
            <p v-if="item.description" class="muted small">{{ item.description }}</p>
            <p v-if="item.attribution" class="muted small">Джерело: {{ item.attribution }}</p>
            <p v-if="safeHttpUrl(item.disclosure_url)">
              <a
                :href="safeHttpUrl(item.disclosure_url) ?? undefined"
                target="_blank"
                rel="noopener noreferrer nofollow"
              >
                Офіційне розкриття ↗
              </a>
            </p>
          </details>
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

<style scoped>
.breach-domain {
  display: inline-block;
  margin-left: 8px;
  color: var(--signal);
  font-size: 0.76rem;
  font-family: var(--font-mono);
  text-decoration: none;
}

.breach-domain:hover {
  text-decoration: underline;
}

.breach-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 2px 12px;
  margin-top: 4px;
  color: var(--muted);
  font-size: 0.76rem;
}

.breach-data-label {
  margin: 8px 0 0;
  color: var(--muted);
  font-size: 0.76rem;
}

.breach-actions {
  margin: 8px 0 0;
  padding-left: 18px;
  color: var(--ink-2);
  font-size: 0.82rem;
  line-height: 1.45;
}

.breach-actions li {
  margin-bottom: 2px;
}

.breach-password-note {
  margin-top: 6px;
}

.breach-details {
  margin-top: 6px;
}

.breach-details summary {
  cursor: pointer;
  color: var(--ink-2);
  font-size: 0.82rem;
}

.breach-details p {
  margin: 5px 0 0;
}

.breach-details a {
  color: var(--signal);
  font-size: 0.82rem;
}

.class-summary {
  margin-top: 8px;
}
</style>
