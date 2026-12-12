<script setup lang="ts">
import { onMounted, ref } from 'vue'

import { api, errorMessage } from '../api/client'
import type { AuditReport, ScanResult } from '../api/types'
import AuditReportCard from '../components/AuditReportCard.vue'
import ScanResultCard from '../components/ScanResult.vue'

const url = ref('https://example.com')
const allowUrlscan = ref(false)
const urlscanReady = ref<boolean | null>(null)
const loading = ref(false)
const error = ref('')
const target = ref('')
const report = ref<AuditReport | null>(null)
const warnings = ref<string[]>([])
const auditStatus = ref('')
const scan = ref<ScanResult | null>(null)

onMounted(async () => {
  try {
    urlscanReady.value = (await api.auditOptions()).urlscan
  } catch {
    urlscanReady.value = null
  }
})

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
      <input
        v-model="allowUrlscan"
        type="checkbox"
        :disabled="loading || urlscanReady === false"
      />
      <span>
        Дозволити нове сканування URLScan (<code>unlisted</code>), якщо для сайту немає
        збереженого. Посилання стане відомим URLScan.
        <template v-if="urlscanReady === false">
          Недоступно: додайте безкоштовний <code>URLSCAN_API_KEY</code> у <code>mcp.env</code>.
        </template>
      </span>
    </label>

    <p class="audit-note">
      Активні атаки, SQL injection, brute force і packet spoofing тут не виконуються.
      Для активного ZAP-сканування перейдіть на сторінку
      <RouterLink to="/engagement">«Оцінка сайту»</RouterLink>.
    </p>

    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="loading" class="muted">Збираю пасивні дані з URLScan, VirusTotal, RDAP і DNS…</p>

    <template v-if="report">
      <AuditReportCard :report="report" :target="target" />
      <p v-if="warnings.length" class="muted small">
        Частина джерел була неповною: {{ warnings.join('; ') }}.
      </p>
      <ScanResultCard v-if="scan" :scan="scan" />
    </template>

    <p v-else-if="auditStatus === 'refused'" class="error">
      Аудит скасовано: внутрішні або некоректні адреси не перевіряються.
    </p>
  </section>
</template>
