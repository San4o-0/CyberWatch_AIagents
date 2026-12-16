<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { api, errorMessage } from '../api/client'
import { auth } from '../auth'
import type {
  EngagementReport,
  EngagementStatus,
  EngagementSummary,
  LabReport,
  LabStatus,
} from '../api/types'
import ConfirmCard from '../components/ConfirmCard.vue'
import EngagementReportCard from '../components/EngagementReportCard.vue'
import LabReportCard from '../components/LabReportCard.vue'
import {
  LAB_SCAN_ATTESTATION,
  LAB_SCAN_EXPLANATION,
  POSTURE_CHECK_ATTESTATION,
  POSTURE_CHECK_EXPLANATION,
} from '../utils/consent'
import { formatDate } from '../utils/format'

type ScanMode = 'fast' | 'full'

const statusInfo = ref<EngagementStatus | null>(null)
const target = ref('')
const loading = ref(false)
const error = ref('')
const scanMode = ref<ScanMode>('fast')
// The check the person asked for and has not confirmed yet; the card asks once per run.
const pendingConfirm = ref<ScanMode | null>(null)
const report = ref<EngagementReport | null>(null)
const labReport = ref<LabReport | null>(null)
const labStatus = ref<LabStatus | null>(null)
const labChecking = ref(false)
const runs = ref<EngagementSummary[]>([])
const runsLoading = ref(false)

const advancedOpen = ref(false)
const roeText = ref('')
const manualRoe = ref(false)

function normalizeTarget(value: string): string {
  const trimmed = value.trim()
  if (!trimmed) return ''
  return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`
}

function targetHost(value = target.value): string {
  try {
    return new URL(normalizeTarget(value)).hostname
  } catch {
    return ''
  }
}

function operatorEmail(): string {
  return auth.state.user?.email || 'Власник сайту'
}

function autoRoe(): Record<string, unknown> {
  const now = new Date()
  const host = targetHost()
  return {
    engagement_id: `CW-${now.toISOString().slice(0, 10).replaceAll('-', '')}-${Math.floor(
      Math.random() * 900 + 100,
    )}`,
    operator: operatorEmail(),
    authorized_by: operatorEmail(),
    issued_at: now.toISOString(),
    expires_at: new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString(),
    mode: 'lab',
    targets: host ? [host] : [],
    exclude: [],
    phases: ['recon', 'posture'],
    read_only: true,
    limits: { max_requests: 20, requests_per_second: 1, evidence_rows: 3 },
  }
}

const parsedAdvanced = computed<Record<string, unknown> | null>(() => {
  try {
    const value = JSON.parse(roeText.value)
    return value && typeof value === 'object' ? (value as Record<string, unknown>) : null
  } catch {
    return null
  }
})

const effectiveRoe = computed<Record<string, unknown> | null>(() =>
  manualRoe.value ? parsedAdvanced.value : autoRoe(),
)

const enabled = computed(() => statusInfo.value?.enabled === true)
const fullReady = computed(
  () => labStatus.value?.enabled === true && labStatus.value?.zap_available === true,
)
const canRun = computed(() => {
  if (loading.value || pendingConfirm.value !== null || targetHost() === '') return false
  if (scanMode.value === 'full') return fullReady.value
  return enabled.value && effectiveRoe.value !== null
})

const chatPrompt = computed(() =>
  labReport.value ? 'Що знайшов ZAP?' : 'Поясни результати останнього огляду сайту',
)

function resetRoe(): void {
  roeText.value = JSON.stringify(autoRoe(), null, 2)
  manualRoe.value = false
}

function onAdvancedToggle(event: Event): void {
  const details = event.target as HTMLDetailsElement
  advancedOpen.value = details.open
  if (details.open && !manualRoe.value) resetRoe()
}

function useUrlAsTarget(): void {
  error.value = ''
  if (!parsedAdvanced.value) {
    error.value = 'RoE: спочатку виправте JSON.'
    return
  }
  const host = targetHost()
  if (!host) {
    error.value = 'Некоректний URL цілі.'
    return
  }
  roeText.value = JSON.stringify({ ...parsedAdvanced.value, targets: [host] }, null, 2)
  manualRoe.value = true
}

async function loadStatus(): Promise<void> {
  try {
    statusInfo.value = await api.engagementStatus()
  } catch (caught) {
    error.value = errorMessage(caught)
  }
}

async function loadLabStatus(): Promise<void> {
  labChecking.value = true
  try {
    labStatus.value = await api.labStatus()
  } catch (caught) {
    labStatus.value = null
    error.value = errorMessage(caught)
  } finally {
    labChecking.value = false
  }
}

function selectMode(mode: ScanMode): void {
  if (scanMode.value === mode) return
  scanMode.value = mode
  pendingConfirm.value = null
  error.value = ''
  if (mode === 'full' && labStatus.value === null) void loadLabStatus()
}

async function loadRuns(): Promise<void> {
  runsLoading.value = true
  try {
    runs.value = await api.listEngagementRuns()
  } catch {
    // History is secondary; the setup card already shows configuration errors.
  } finally {
    runsLoading.value = false
  }
}

function requestRun(): void {
  if (!canRun.value) return
  error.value = ''
  pendingConfirm.value = scanMode.value
}

async function confirmRun(): Promise<void> {
  const mode = pendingConfirm.value
  pendingConfirm.value = null
  if (mode === 'full') await runFullScan()
  else if (mode === 'fast') await runPostureCheck()
}

async function runPostureCheck(): Promise<void> {
  const roe = effectiveRoe.value
  if (!roe) {
    error.value = 'RoE: некоректний JSON у розширених налаштуваннях.'
    return
  }
  loading.value = true
  report.value = null
  labReport.value = null
  try {
    const response = await api.runEngagement(roe, normalizeTarget(target.value), true)
    report.value = response.report
    await loadRuns()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function runFullScan(): Promise<void> {
  if (!fullReady.value) return
  loading.value = true
  report.value = null
  labReport.value = null
  try {
    const response = await api.labScan(normalizeTarget(target.value), true)
    labReport.value = response.report
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function openRun(id: string): Promise<void> {
  try {
    const detail = await api.getEngagementRun(id)
    report.value = detail.report
    labReport.value = null
    target.value = detail.report.target
  } catch (caught) {
    error.value = errorMessage(caught)
  }
}

async function deleteRun(id: string): Promise<void> {
  try {
    await api.deleteEngagementRun(id)
    await loadRuns()
  } catch (caught) {
    error.value = errorMessage(caught)
  }
}

onMounted(() => {
  void loadStatus()
  void loadRuns()
})
</script>

<template>
  <section>
    <header class="page-head">
      <div>
        <p class="eyebrow">Для власників сайтів</p>
        <h1>Перевірити свій сайт</h1>
        <p class="muted">
          Швидка оцінка — read-only огляд заголовків і cookies. Повне сканування — активний
          скан ZAP (SQLi, XSS, traversal) лише для сайту, на який маєте письмовий дозвіл.
          Питання про результат — у <RouterLink to="/chat">чаті</RouterLink>.
        </p>
      </div>
      <span class="soft-badge">{{ scanMode === 'full' ? 'ZAP active' : 'read-only' }}</span>
    </header>

    <div class="engagement-main">
      <section class="engagement-card setup-card">
        <div v-if="statusInfo && !statusInfo.enabled" class="setup-disabled">
          <h2>Оцінка вимкнена</h2>
          <p class="muted">
            Увімкніть <code>ENGAGEMENT_ENABLED=true</code> у <code>.env</code> і перезапустіть
            backend.
          </p>
        </div>

        <template v-else>
          <div class="target-row">
            <input
              v-model="target"
              type="text"
              inputmode="url"
              placeholder="https://your-site.example"
              aria-label="URL сайту"
              :disabled="loading"
            />
            <button class="primary-button" type="button" :disabled="!canRun" @click="requestRun">
              {{
                loading
                  ? scanMode === 'full'
                    ? 'ZAP сканує…'
                    : 'Перевіряю…'
                  : scanMode === 'full'
                    ? 'Запустити повне сканування'
                    : 'Перевірити сайт'
              }}
            </button>
          </div>

          <div class="mode-switch" role="tablist" aria-label="Режим перевірки">
            <button
              type="button"
              :class="{ active: scanMode === 'fast' }"
              :disabled="loading"
              @click="selectMode('fast')"
            >
              Швидка оцінка
            </button>
            <button
              type="button"
              :class="{ active: scanMode === 'full' }"
              :disabled="loading"
              @click="selectMode('full')"
            >
              Повне сканування
            </button>
          </div>

          <p class="setup-note muted small">
            <template v-if="scanMode === 'fast'">
              <span v-if="targetHost()">Ціль: <strong>{{ targetHost() }}</strong> · </span>
              3 read-only запити · заголовки, cookies, HTTPS, robots.txt і security.txt
              <span v-if="manualRoe"> · ручні налаштування RoE</span>
            </template>
            <template v-else>
              <span v-if="targetHost()">Ціль: <strong>{{ targetHost() }}</strong> · </span>
              ZAP spider + active scan (SQLi, XSS, traversal, injection) · 2–4 хв · потрібен
              <code>LAB_MODE=true</code> і запущений ZAP
            </template>
          </p>

          <p
            v-if="scanMode === 'full' && !labChecking && !fullReady"
            class="warning-box setup-warning"
          >
            ZAP недоступний. Увімкніть <code>LAB_MODE=true</code> у <code>.env</code> і
            запустіть: <code>docker compose --profile lab up -d zap</code>, потім оновіть
            сторінку.
          </p>

          <ConfirmCard
            v-if="pendingConfirm === 'full'"
            icon="⚡"
            eyebrow="Потрібне підтвердження"
            title="Запустити повне сканування?"
            :target="normalizeTarget(target)"
            :explanation="LAB_SCAN_EXPLANATION"
            :attestation="LAB_SCAN_ATTESTATION"
            confirm-label="Запустити сканування"
            cancel-label="Не запускати"
            note="Без підтвердження нічого не запускається."
            @confirm="confirmRun"
            @cancel="pendingConfirm = null"
          />
          <ConfirmCard
            v-else-if="pendingConfirm === 'fast'"
            title="Перевірити цей сайт?"
            :target="normalizeTarget(target)"
            :explanation="POSTURE_CHECK_EXPLANATION"
            :attestation="POSTURE_CHECK_ATTESTATION"
            confirm-label="Перевірити"
            @confirm="confirmRun"
            @cancel="pendingConfirm = null"
          />

          <details class="advanced" @toggle="onAdvancedToggle">
            <summary>Розширені налаштування (RoE)</summary>
            <p class="muted small">
              Зазвичай це не потрібно: RoE генерується автоматично з URL.
              <span v-if="advancedOpen && !parsedAdvanced" class="error">JSON некоректний.</span>
            </p>
            <textarea
              v-if="advancedOpen"
              v-model="roeText"
              class="roe-input"
              rows="14"
              spellcheck="false"
              @input="manualRoe = true"
            ></textarea>
            <div v-if="advancedOpen" class="advanced-actions">
              <button class="secondary-button" type="button" @click="resetRoe">
                Згенерувати заново
              </button>
              <button class="secondary-button" type="button" @click="useUrlAsTarget">
                Заповнити targets з URL
              </button>
            </div>
          </details>

          <p v-if="loading" class="status-banner" role="status">
            {{
              scanMode === 'full'
                ? 'ZAP виконує spider та active scan. Це може зайняти 2–4 хвилини.'
                : 'Виконую scoped-запити. Це зазвичай кілька секунд.'
            }}
          </p>
          <p v-if="error" class="error" role="alert">{{ error }}</p>
        </template>
      </section>

      <template v-if="report">
        <EngagementReportCard :report="report" />
        <p class="muted small discuss-line">
          <RouterLink :to="{ path: '/chat', query: { prompt: chatPrompt } }">
            Обговорити в чаті →
          </RouterLink>
          Наприклад: «Що виправити першим?» або «Чи є критичні проблеми?».
        </p>
      </template>

      <LabReportCard v-if="labReport" :report="labReport" />

      <details class="engagement-card history-card">
        <summary>Історія оглядів ({{ runs.length }})</summary>
        <p v-if="runsLoading" class="muted small">Завантажую…</p>
        <div v-else-if="runs.length" class="history-list">
          <div v-for="item in runs" :key="item.id" class="history-row">
            <button class="history-open" type="button" @click="openRun(item.id)">
              <strong>{{ item.engagement_id }}</strong>
              <span class="muted small">{{ item.target_display }}</span>
            </button>
            <span class="muted small">{{ item.risk_level }} · {{ formatDate(item.created_at) }}</span>
            <button class="link-button" type="button" @click="deleteRun(item.id)">Видалити</button>
          </div>
        </div>
        <p v-else class="muted small">Ще немає оглядів.</p>
      </details>
    </div>
  </section>
</template>

<style scoped>
.engagement-main {
  display: flex;
  flex-direction: column;
  gap: 18px;
  min-width: 0;
  width: min(960px, 100%);
}

.engagement-card {
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  background: var(--card);
  color: var(--ink);
  box-shadow: var(--shadow);
  padding: 20px;
}

.setup-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.target-row {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
}

.target-row input {
  flex: 1 1 280px;
  min-width: 0;
}

.engagement-card input[type='text'],
.engagement-card textarea {
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  background: rgba(250, 247, 239, 0.65);
  color: var(--ink);
  padding: 11px 13px;
  font: inherit;
  outline: none;
}

.engagement-card input[type='text']:focus,
.engagement-card textarea:focus {
  border-color: var(--signal);
  box-shadow: 0 0 0 3px rgba(217, 79, 43, 0.13);
}

.mode-switch {
  display: inline-flex;
  gap: 4px;
  align-self: flex-start;
  padding: 4px;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--paper-2);
}

.mode-switch button {
  border: 0;
  border-radius: var(--radius);
  background: transparent;
  color: var(--ink-2);
  padding: 7px 12px;
  font: inherit;
  font-size: 0.86rem;
  cursor: pointer;
}

.mode-switch button.active {
  background: var(--card);
  color: var(--ink);
  box-shadow: 0 1px 0 rgba(22, 22, 19, 0.12);
}

.mode-switch button:disabled {
  cursor: default;
  opacity: 0.6;
}

.setup-note {
  margin: 0;
}

.setup-warning {
  margin: 0;
  padding: 10px 12px;
  line-height: 1.5;
}

.advanced {
  border-top: 1px dashed var(--line);
  padding-top: 12px;
}

.advanced summary,
.history-card summary {
  cursor: pointer;
  color: var(--ink-2);
  font-weight: 600;
}

.roe-input {
  width: 100%;
  margin-top: 10px;
  font-family: var(--font-mono);
  font-size: 0.8rem;
  line-height: 1.45;
  resize: vertical;
}

.advanced-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 10px;
}

.discuss-line {
  margin: -6px 0 0 4px;
}

.history-card {
  padding-top: 16px;
  padding-bottom: 16px;
}

.history-list {
  display: flex;
  flex-direction: column;
  margin-top: 8px;
}

.history-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto;
  gap: 10px;
  align-items: center;
  padding: 10px 0;
  border-bottom: 1px solid var(--line);
}

.history-open {
  display: grid;
  gap: 2px;
  text-align: left;
  border: 0;
  background: transparent;
  color: var(--ink);
  padding: 0;
  cursor: pointer;
  min-width: 0;
}

.history-open span {
  word-break: break-all;
}

@media (max-width: 560px) {
  .history-row {
    grid-template-columns: 1fr;
  }
}
</style>
