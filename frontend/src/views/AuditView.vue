<script setup lang="ts">
import { computed, ref } from 'vue'

import { api, errorMessage } from '../api/client'
import type { AuditCheckStatus, AuditReport, ScanResult } from '../api/types'
import RiskBadge from '../components/RiskBadge.vue'
import ScanResultCard from '../components/ScanResult.vue'

const url = ref('https://example.com')
const allowUrlscan = ref(false)
const loading = ref(false)
const error = ref('')
const target = ref('')
const report = ref<AuditReport | null>(null)
const warnings = ref<string[]>([])
const auditStatus = ref('')
const scan = ref<ScanResult | null>(null)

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
  for (const check of report.value?.checks ?? []) result[check.status] += 1
  return result
})

const failedChecks = computed(
  () => report.value?.checks.filter((check) => check.status === 'fail') ?? [],
)

async function runAudit(): Promise<void> {
  const value = url.value.trim()
  if (!value || loading.value) return
  loading.value = true
  error.value = ''
  report.value = null
  warnings.value = []
  auditStatus.value = ''
  scan.value = null
  try {
    const response = await api.audit(value, allowUrlscan.value)
    target.value = response.target_display
    report.value = response.report
    warnings.value = response.warnings
    auditStatus.value = response.status
    scan.value = response.scan_result
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

function printReport(): void {
  window.print()
}
</script>

<template>
  <section>
    <header class="page-head">
      <div>
        <p class="eyebrow">Пасивний security posture</p>
        <h1>Аудит сайту</h1>
        <p class="muted">
          Перевірка заголовків безпеки, HTTPS, DNS, пошти й приватності за відкритими
          метаданими. Це не SQLi-сканер і не активний pentest.
        </p>
      </div>
    </header>

    <form class="audit-form" @submit.prevent="runAudit">
      <label class="sr-only" for="audit-url">URL сайту</label>
      <input
        id="audit-url"
        v-model="url"
        type="text"
        inputmode="url"
        placeholder="https://example.com"
        :disabled="loading"
      />
      <button class="primary-button" type="submit" :disabled="loading || !url.trim()">
        {{ loading ? 'Аналізую…' : 'Перевірити сайт' }}
      </button>
    </form>

    <label class="audit-consent">
      <input v-model="allowUrlscan" type="checkbox" :disabled="loading" />
      <span>
        Дозволити нове сканування URLScan (<code>unlisted</code>), якщо для сайту немає
        збереженого. Посилання стане відомим URLScan.
      </span>
    </label>

    <p class="audit-note">
      Активні атаки, SQL injection, brute force і packet spoofing не виконуються. Для таких
      перевірок потрібен окремий авторизований lab-стенд.
    </p>

    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="loading" class="muted">Збираю пасивні дані з URLScan, VirusTotal, RDAP і DNS…</p>

    <template v-if="report">
      <article class="report-card audit-report">
        <header class="report-head">
          <div>
            <p class="eyebrow">Результат аудиту</p>
            <h2 class="break-all">{{ target }}</h2>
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

        <p v-if="warnings.length" class="muted small">
          Частина джерел була неповною: {{ warnings.join('; ') }}.
        </p>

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
            <li v-for="check in failedChecks" :key="check.id">{{ check.title }} — {{ check.details }}</li>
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
          <button class="secondary-button no-print" type="button" @click="printReport">
            Зберегти PDF
          </button>
        </footer>
      </article>

      <ScanResultCard v-if="scan" :scan="scan" />
    </template>

    <p v-else-if="auditStatus === 'refused'" class="error">
      Аудит скасовано: внутрішні або некоректні адреси не перевіряються.
    </p>
  </section>
</template>
