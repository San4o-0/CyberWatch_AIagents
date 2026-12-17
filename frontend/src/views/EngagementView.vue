<script setup lang="ts">
import { computed, nextTick, onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { api, errorMessage } from '../api/client'
import { auth } from '../auth'
import type {
  EngagementChatTurn,
  EngagementReport,
  EngagementStatus,
  EngagementSummary,
  LabReport,
  LabStatus,
} from '../api/types'

type ScanMode = 'fast' | 'full'

const statusInfo = ref<EngagementStatus | null>(null)
const target = ref('')
const confirmed = ref(false)
const loading = ref(false)
const error = ref('')
const scanMode = ref<ScanMode>('fast')
const report = ref<EngagementReport | null>(null)
const labReport = ref<LabReport | null>(null)
const labStatus = ref<LabStatus | null>(null)
const labChecking = ref(false)
const runs = ref<EngagementSummary[]>([])
const runsLoading = ref(false)

const advancedOpen = ref(false)
const roeText = ref('')
const manualRoe = ref(false)

const chatMessages = ref<EngagementChatTurn[]>([])
const chatContextKey = ref<string | null>(null)
const chatInput = ref('')
const chatLoading = ref(false)
const chatError = ref('')
const chatLog = ref<HTMLElement | null>(null)

const GREETING =
  'Привіт! Я допоможу розібратися з безпекою вашого сайту. ' +
  'Запустіть швидку оцінку або повне сканування, і я поясню знахідки ' +
  'та підкажу, що виправити першим.'

function greeting(): EngagementChatTurn[] {
  return [{ role: 'assistant', content: GREETING }]
}

const suggestions = [
  'Що виправити першим?',
  'Поясни знахідки простими словами',
  'Чи є критичні проблеми?',
]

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

function targetAuthority(value = target.value): string {
  try {
    // `host` keeps a non-default port (localhost:5173), which local dev sites need.
    return new URL(normalizeTarget(value)).host.toLowerCase()
  } catch {
    return ''
  }
}

function operatorEmail(): string {
  return auth.state.user?.email || 'Власник сайту'
}

function autoRoe(): Record<string, unknown> {
  const now = new Date()
  const host = targetAuthority()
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
  if (!confirmed.value || loading.value || targetHost() === '') return false
  if (scanMode.value === 'full') return fullReady.value
  return enabled.value && effectiveRoe.value !== null
})

const chatReport = computed<EngagementReport | LabReport | null>(
  () => report.value ?? labReport.value,
)

const counts = computed(() => {
  const result = { high: 0, medium: 0, low: 0, info: 0 }
  for (const finding of report.value?.findings ?? []) result[finding.severity] += 1
  return result
})

const labCounts = computed(() => {
  const result = { high: 0, medium: 0, low: 0, info: 0 }
  for (const alert of labReport.value?.alerts ?? []) {
    const risk = alert.risk.toLowerCase()
    if (risk === 'high' || risk === 'medium' || risk === 'low') result[risk] += 1
    else result.info += 1
  }
  return result
})

function alertSeverity(risk: string): 'high' | 'medium' | 'low' | 'info' {
  const value = risk.toLowerCase()
  return value === 'high' || value === 'medium' || value === 'low' ? value : 'info'
}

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
  const host = targetAuthority()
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

async function scrollChat(): Promise<void> {
  await nextTick()
  if (chatLog.value) chatLog.value.scrollTop = chatLog.value.scrollHeight
}

async function loadChatHistory(key: string): Promise<EngagementChatTurn[]> {
  try {
    const history = await api.engagementChatHistory(key)
    return history.messages
  } catch {
    return []
  }
}

async function restoreLatestChat(): Promise<void> {
  try {
    const history = await api.engagementChatHistory()
    const key = history.context_key
    if (!key || !history.messages.length) return
    chatContextKey.value = key
    chatMessages.value = history.messages
    if (key.startsWith('engagement:')) {
      try {
        const detail = await api.getEngagementRun(key.slice('engagement:'.length))
        report.value = detail.report
        labReport.value = null
        target.value = detail.report.target
      } catch {
        // The run could have been deleted; keep the saved chat visible.
      }
    } else if (key.startsWith('lab:')) {
      try {
        const detail = await api.getLabScan(key.slice('lab:'.length))
        labReport.value = detail.report
        report.value = null
        target.value = detail.target_display
      } catch {
        // The scan could have been deleted; keep the saved chat visible.
      }
    }
    void scrollChat()
  } catch {
    // Chat history is optional; the page still works without it.
  }
}

async function sendChat(preset?: string): Promise<void> {
  const text = (preset ?? chatInput.value).trim()
  if (!text || chatLoading.value) return
  chatError.value = ''
  chatMessages.value.push({ role: 'user', content: text })
  chatInput.value = ''
  chatLoading.value = true
  void scrollChat()
  try {
    const history = chatMessages.value.slice(0, -1).slice(-10)
    const response = await api.engagementChat(
      text,
      chatReport.value,
      history,
      chatContextKey.value ?? undefined,
    )
    if (response.context_key) chatContextKey.value = response.context_key
    chatMessages.value.push({ role: 'assistant', content: response.reply })
  } catch (caught) {
    chatError.value = errorMessage(caught)
  } finally {
    chatLoading.value = false
    void scrollChat()
  }
}

async function runAssessment(): Promise<void> {
  if (scanMode.value === 'full') {
    await runFullScan()
    return
  }
  error.value = ''
  const roe = effectiveRoe.value
  if (!roe) {
    error.value = 'RoE: некоректний JSON у розширених налаштуваннях.'
    return
  }
  loading.value = true
  report.value = null
  labReport.value = null
  try {
    const response = await api.runEngagement(roe, normalizeTarget(target.value), confirmed.value)
    const result = response.report
    if (result) {
      report.value = result
      chatContextKey.value = `engagement:${response.run_id ?? result.engagement_id}`
      chatMessages.value = [
        ...greeting(),
        {
          role: 'assistant',
          content:
            `Огляд завершено. Ризик: ${result.risk_level}. ` +
            `Знайдено пунктів: ${result.findings.length}. ` +
            'Запитайте, що виправити першим, або попросіть пояснити будь-яку знахідку.',
        },
      ]
      void scrollChat()
    }
    await loadRuns()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function runFullScan(): Promise<void> {
  error.value = ''
  if (!confirmed.value || !fullReady.value) return
  loading.value = true
  report.value = null
  labReport.value = null
  try {
    const response = await api.labScan(normalizeTarget(target.value), true)
    const result = response.report
    if (result) {
      labReport.value = result
      chatContextKey.value = response.scan_id ? `lab:${response.scan_id}` : null
      chatMessages.value = [
        ...greeting(),
        {
          role: 'assistant',
          content:
            `Повне сканування ZAP завершено. Ризик: ${result.risk_level}. ` +
            `Типів проблем: ${result.alerts.length}. ` +
            'Запитайте, що виправити першим, або попросіть пояснити будь-яке сповіщення.',
        },
      ]
      void scrollChat()
    }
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
    const key = `engagement:${detail.id}`
    chatContextKey.value = key
    const restored = await loadChatHistory(key)
    chatMessages.value = restored.length
      ? restored
      : [
          ...greeting(),
          {
            role: 'assistant',
            content: `Завантажено звіт ${detail.engagement_id} для ${detail.target_display}. Можете запитати про його знахідки.`,
          },
        ]
    void scrollChat()
  } catch (caught) {
    error.value = errorMessage(caught)
  }
}

async function deleteRun(id: string): Promise<void> {
  try {
    await api.deleteEngagementRun(id)
    if (chatContextKey.value === `engagement:${id}`) {
      report.value = null
      target.value = ''
      chatContextKey.value = null
      chatMessages.value = greeting()
      chatError.value = ''
    }
    await loadRuns()
  } catch (caught) {
    error.value = errorMessage(caught)
  }
}

function formatDate(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString('uk-UA')
}

onMounted(() => {
  chatMessages.value = greeting()
  void restoreLatestChat()
  void loadStatus()
  void loadRuns()
})
</script>

<template>
  <section>
    <header class="page-head">
      <div>
        <p class="eyebrow">Безпека вашого сайту</p>
        <h1>Оцінка сайту</h1>
        <p class="muted">
          Швидка оцінка — read-only огляд заголовків і cookies. Повне сканування — ZAP
          active scan (SQLi, XSS, traversal) лише для сайту, на який маєте письмовий дозвіл.
        </p>
      </div>
      <span class="soft-badge">{{ scanMode === 'full' ? 'ZAP active' : 'read-only' }}</span>
    </header>

    <div class="engagement-grid">
      <div class="engagement-main">
        <section class="engagement-card setup-card">
          <div v-if="statusInfo && !statusInfo.enabled" class="setup-disabled">
            <h2>Оцінка вимкнена</h2>
            <p class="muted">
              Увімкніть <code>ENGAGEMENT_ENABLED=true</code> у <code>.env</code> і
              перезапустіть backend.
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
              <button class="primary-button" type="button" :disabled="!canRun" @click="runAssessment">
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

            <label class="check-option">
              <input v-model="confirmed" type="checkbox" :disabled="loading" />
              <span>
                Я власник цього сайту або маю письмовий дозвіл на перевірку.
              </span>
            </label>

            <p class="setup-note muted small">
              <template v-if="scanMode === 'fast'">
                <span v-if="targetHost()">Ціль: <strong>{{ targetHost() }}</strong> · </span>
                3 read-only запити · заголовки, cookies, HTTPS, robots.txt і security.txt
                <span v-if="manualRoe"> · ручні налаштування RoE</span>
              </template>
              <template v-else>
                <span v-if="targetHost()">Ціль: <strong>{{ targetHost() }}</strong> · </span>
                ZAP spider + active scan (SQLi, XSS, traversal, injection) · 2–4 хв ·
                активний скан надсилає тестові payload-и · потрібен
                <code>LAB_MODE=true</code> і запущений ZAP
              </template>
            </p>

            <p
              v-if="scanMode === 'full' && !labChecking && !fullReady"
              class="warning-box setup-warning"
            >
              ZAP недоступний. Увімкніть <code>LAB_MODE=true</code> у <code>.env</code> і
              запустіть:
              <code>docker compose --profile lab up -d zap</code>, потім оновіть сторінку.
            </p>

            <details class="advanced" @toggle="onAdvancedToggle">
              <summary>Розширені налаштування (RoE)</summary>
              <p class="muted small">
                Зазвичай це не потрібно: RoE генерується автоматично з URL.
                <span v-if="advancedOpen && !parsedAdvanced" class="error">
                  JSON некоректний.
                </span>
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

        <section v-if="report" class="engagement-card">
          <div class="result-head">
            <div>
              <p class="eyebrow">{{ report.engagement_id }} · {{ report.mode }}</p>
              <h2>{{ report.target }}</h2>
              <p class="muted small">
                {{ report.final_url }} · HTTP {{ report.base_status }} ·
                {{ report.requests_used }}/{{ report.requests_limit }} запитів
              </p>
            </div>
            <span class="risk-pill" :class="`risk-${report.risk_level}`">
              Ризик: {{ report.risk_level }}
            </span>
          </div>

          <div class="result-badges">
            <span class="source-tag sev-high">high {{ counts.high }}</span>
            <span class="source-tag sev-medium">medium {{ counts.medium }}</span>
            <span class="source-tag sev-low">low {{ counts.low }}</span>
            <button
              class="link-button"
              type="button"
              @click="sendChat('Поясни знахідки цього огляду простими словами')"
            >
              Запитати агента про цей звіт
            </button>
          </div>

          <div v-if="report.findings.length" class="findings-list">
            <article
              v-for="finding in report.findings"
              :key="finding.id"
              class="finding-card"
              :class="`finding-${finding.severity}`"
            >
              <div class="finding-head">
                <strong>{{ finding.title }}</strong>
                <span class="severity">{{ finding.severity }}</span>
              </div>
              <p class="muted small">{{ finding.details }}</p>
              <p class="finding-fix"><strong>Що зробити:</strong> {{ finding.fix }}</p>
            </article>
          </div>
          <p v-else class="empty-result muted">Проблем у межах posture-огляду не виявлено.</p>

          <details class="probes">
            <summary>Додаткові перевірки ({{ report.probes.length }})</summary>
            <ul>
              <li v-for="probe in report.probes" :key="probe.path">
                <code>{{ probe.path }}</code> → {{ probe.status ?? 'помилка' }}
                <template v-if="probe.note"> — {{ probe.note }}</template>
              </li>
              <li v-if="report.probes.length === 0" class="muted">Не виконувались.</li>
            </ul>
          </details>

          <p class="muted small break-all ledger-line">
            Ledger: {{ report.ledger_records }} записів · head
            <code>{{ report.ledger_head }}</code>
          </p>
          <p class="muted small">{{ report.limitations }}</p>
        </section>

        <section v-if="labReport" class="engagement-card">
          <div class="result-head">
            <div>
              <p class="eyebrow">ZAP · повне сканування</p>
              <h2>{{ labReport.target }}</h2>
              <p class="muted small">{{ labReport.summary }}</p>
            </div>
            <span class="risk-pill" :class="`risk-${labReport.risk_level}`">
              Ризик: {{ labReport.risk_level }}
            </span>
          </div>

          <div class="result-badges">
            <span class="source-tag sev-high">high {{ labCounts.high }}</span>
            <span class="source-tag sev-medium">medium {{ labCounts.medium }}</span>
            <span class="source-tag sev-low">low {{ labCounts.low }}</span>
            <button
              class="link-button"
              type="button"
              @click="sendChat('Поясни результати повного сканування простими словами')"
            >
              Запитати агента про цей звіт
            </button>
          </div>

          <p v-if="labReport.explanation" class="lab-explanation">
            {{ labReport.explanation }}
          </p>

          <div v-if="labReport.alerts.length" class="findings-list">
            <article
              v-for="(alert, index) in labReport.alerts"
              :key="`${alert.plugin_id ?? alert.name}-${index}`"
              class="finding-card"
              :class="`finding-${alertSeverity(alert.risk)}`"
            >
              <div class="finding-head">
                <strong>{{ alert.name }}</strong>
                <span class="severity">{{ alert.risk }}</span>
              </div>
              <p v-if="alert.parameter" class="muted small">Параметр: {{ alert.parameter }}</p>
              <p v-if="alert.description" class="muted small">{{ alert.description }}</p>
              <p v-if="alert.solution" class="finding-fix">
                <strong>Що зробити:</strong> {{ alert.solution }}
              </p>
              <p v-if="alert.url" class="muted small break-all">{{ alert.url }}</p>
            </article>
          </div>
          <p v-else class="empty-result muted">
            ZAP не повернув сповіщень. Це не гарантує відсутності вразливостей.
          </p>

          <p class="muted small">{{ labReport.limitations }}</p>
          <p class="muted small">
            Історія ZAP-сканів — у <RouterLink to="/history">Історії</RouterLink>, вкладка
            «ZAP-скани».
          </p>
        </section>

        <details class="engagement-card history-card">
          <summary>Історія перевірок ({{ runs.length }})</summary>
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
          <p v-else class="muted small">Ще немає перевірок.</p>
        </details>
      </div>

      <aside class="engagement-chat engagement-card">
        <div class="chat-head">
          <div>
            <p class="eyebrow">AI-агент</p>
            <h2>Запитайте про сайт</h2>
          </div>
          <span class="status-dot status-dot-ok" aria-hidden="true"></span>
        </div>

        <div ref="chatLog" class="chat-log" aria-live="polite">
          <div
            v-for="(message, index) in chatMessages"
            :key="index"
            class="chat-bubble"
            :class="message.role"
          >
            {{ message.content }}
          </div>
          <div v-if="chatLoading" class="chat-bubble assistant muted">Думаю…</div>
        </div>

        <div class="chat-suggestions">
          <button
            v-for="suggestion in suggestions"
            :key="suggestion"
            class="chat-suggestion"
            type="button"
            :disabled="chatLoading"
            @click="sendChat(suggestion)"
          >
            {{ suggestion }}
          </button>
        </div>

        <p v-if="chatError" class="error" role="alert">{{ chatError }}</p>

        <div class="chat-composer">
          <input
            v-model="chatInput"
            type="text"
            placeholder="Напишіть питання про безпеку сайту…"
            aria-label="Питання агенту"
            :disabled="chatLoading"
            @keyup.enter="sendChat()"
          />
          <button
            class="primary-button"
            type="button"
            :disabled="chatLoading || !chatInput.trim()"
            @click="sendChat()"
          >
            Надіслати
          </button>
        </div>
      </aside>
    </div>
  </section>
</template>

<style scoped>
.engagement-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.6fr) minmax(320px, 0.95fr);
  gap: 22px;
  align-items: start;
}

.engagement-main {
  display: flex;
  flex-direction: column;
  gap: 18px;
  min-width: 0;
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
.engagement-card textarea,
.chat-composer input {
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  background: rgba(250, 247, 239, 0.65);
  color: var(--ink);
  padding: 11px 13px;
  font: inherit;
  outline: none;
}

.engagement-card input[type='text']:focus,
.engagement-card textarea:focus,
.chat-composer input:focus {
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

.lab-explanation {
  margin: 12px 0;
  padding-left: 12px;
  border-left: 3px solid var(--signal);
  white-space: pre-line;
  color: var(--ink-2);
}

.advanced {
  border-top: 1px dashed var(--line);
  padding-top: 12px;
}

.advanced summary,
.probes summary,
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

.result-head {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  align-items: flex-start;
  flex-wrap: wrap;
}

.result-head h2 {
  margin: 2px 0 4px;
  font-size: clamp(1.25rem, 2.4vw, 1.7rem);
  word-break: break-all;
}

.risk-pill {
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  padding: 6px 10px;
  font-family: var(--font-mono);
  font-size: 0.8rem;
  white-space: nowrap;
  text-transform: uppercase;
}

.risk-high {
  color: #b42318;
  border-color: #b42318;
}

.risk-medium {
  color: #b54708;
  border-color: #b54708;
}

.risk-low {
  color: #175cd3;
  border-color: #175cd3;
}

.result-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin: 12px 0 16px;
}

.sev-high {
  color: #b42318;
  border-color: #b42318;
}

.sev-medium {
  color: #b54708;
  border-color: #b54708;
}

.sev-low {
  color: #175cd3;
  border-color: #175cd3;
}

.findings-list {
  display: grid;
  gap: 10px;
}

.finding-card {
  border: 1px solid var(--line);
  border-left-width: 4px;
  border-radius: var(--radius);
  padding: 12px 14px;
}

.finding-high {
  border-left-color: #b42318;
}

.finding-medium {
  border-left-color: #b54708;
}

.finding-low {
  border-left-color: #175cd3;
}

.finding-info {
  border-left-color: var(--line-strong);
}

.finding-head {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  align-items: center;
}

.severity {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  text-transform: uppercase;
  color: var(--muted);
}

.finding-fix {
  margin: 6px 0 0;
  font-size: 0.92rem;
}

.probes {
  margin-top: 14px;
  border-top: 1px dashed var(--line);
  padding-top: 12px;
}

.probes ul {
  margin: 8px 0 0;
  padding-left: 18px;
}

.ledger-line {
  margin-top: 14px;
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

.engagement-chat {
  position: sticky;
  top: 88px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.chat-head {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  align-items: flex-start;
}

.chat-head h2 {
  margin: 2px 0 0;
  font-size: 1.25rem;
}

.chat-log {
  display: flex;
  flex: 0 1 auto;
  flex-direction: column;
  gap: 10px;
  overflow-y: auto;
  min-height: 160px;
  max-height: 430px;
  padding: 3px;
}

.chat-bubble {
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--paper-2);
  color: var(--ink);
  line-height: 1.5;
  white-space: pre-wrap;
  max-width: 92%;
}

.chat-bubble.assistant {
  align-self: flex-start;
}

.chat-bubble.user {
  align-self: flex-end;
  background: rgba(217, 79, 43, 0.08);
  border-color: rgba(217, 79, 43, 0.35);
}

.chat-suggestions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.chat-suggestion {
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  background: var(--paper-2);
  color: var(--ink-2);
  padding: 5px 8px;
  font-size: 0.78rem;
  cursor: pointer;
  text-align: left;
}

.chat-suggestion:hover {
  border-color: var(--signal);
  color: var(--ink);
}

.chat-composer {
  display: flex;
  gap: 8px;
}

.chat-composer input {
  flex: 1;
  min-width: 0;
}

.empty-result {
  padding: 12px 0;
}

@media (max-width: 980px) {
  .engagement-grid {
    grid-template-columns: 1fr;
  }

  .engagement-chat {
    position: static;
    max-height: none;
  }

  .chat-log {
    max-height: 360px;
  }
}

@media (max-width: 560px) {
  .history-row {
    grid-template-columns: 1fr;
  }
}
</style>
