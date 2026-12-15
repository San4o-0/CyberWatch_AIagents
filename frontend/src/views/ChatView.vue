<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'

import { ApiError, api, errorMessage } from '../api/client'
import type {
  AuditReport,
  ChatResponse,
  LabReport,
  PendingAction,
  Report,
  RiskLevel,
  RunStatus,
  ScanResult,
} from '../api/types'
import AuditReportCard from '../components/AuditReportCard.vue'
import BreachCard from '../components/BreachCard.vue'
import ConsentCard from '../components/ConsentCard.vue'
import FileDeepCheck from '../components/FileDeepCheck.vue'
import LabReportCard from '../components/LabReportCard.vue'
import ReportCard from '../components/ReportCard.vue'
import RiskBadge from '../components/RiskBadge.vue'
import ScanResultCard from '../components/ScanResult.vue'
import UsernameCard from '../components/UsernameCard.vue'
import { fingerprintFile } from '../fileFingerprint'

interface ChatMessage {
  id: number
  role: 'user' | 'assistant'
  text: string
  time: string
  report?: Report
  auditReport?: AuditReport
  labReport?: LabReport
  warnings?: string[]
  scan?: ScanResult
  status?: RunStatus
  target?: string
  // A file dropped into the chat: kept for the optional deep check in the report panel.
  file?: File
  sha256?: string
}

const examples = [
  {
    label: 'Підозріле посилання',
    icon: '↗',
    text: 'Чи безпечно переходити за https://privat-bank24.com/login?',
  },
  {
    label: 'Перевірка пошти',
    icon: '@',
    text: 'Перевір мою пошту test@hibp-integration-tests.com на витоки',
  },
  {
    label: 'Перевірка нікнейма',
    icon: '#',
    text: 'Перевір нікнейм soxoj і покажи публічні акаунти',
  },
  {
    label: 'SMS-шахрайство',
    icon: '!',
    text: 'Терміново! Ваш рахунок буде заблоковано. Перейдіть за посиланням https://example.com/verify і введіть пароль.',
  },
  {
    label: 'Порада',
    icon: '?',
    text: 'Я ввів пароль на підозрілому сайті, що робити?',
  },
  {
    label: 'Аудит сайту',
    icon: '⌂',
    text: 'Зроби аудит сайту https://example.com',
  },
  {
    label: 'Повне сканування',
    icon: '⚡',
    text: 'Запусти повне сканування http://juice-shop:3000',
  },
]

const chatStages = [
  'Аналізую запит…',
  'Перевіряю домен і посилання…',
  'Читаю дані зовнішніх сервісів…',
  'Формую звіт і поради…',
]
const fileStages = [
  'Рахую SHA-256 у браузері…',
  'Визначаю справжній тип файлу…',
  'Перевіряю хеш у VirusTotal…',
  'Формую звіт…',
]
const labStages = [
  'Запускаю ZAP…',
  'Павук обходить сторінки сайту…',
  'Активний скан: SQL-ін’єкції, XSS, обхід шляхів…',
  'Групую знахідки й готую пояснення…',
]
const CHAT_HINT = 'Зазвичай це займає до 15 секунд, зі скануванням — до 90.'

const greeting =
  'Вітаю! Надішліть посилання, домен, адресу пошти, нікнейм, текст підозрілого повідомлення або перетягніть сюди файл. Можу зробити аудит сайту («аудит https://…») чи запропонувати повне сканування вразливостей. Усе перевірю в доступних джерелах і поясню простими словами.'

let nextId = 1
let progressTimer: ReturnType<typeof setInterval> | undefined
let mediaQuery: MediaQueryList | null = null

const messages = ref<ChatMessage[]>([])
const input = ref('')
const loading = ref(false)
const error = ref('')
const conversationId = ref<string | null>(null)
const pendingActions = ref<PendingAction[]>([])
const busyAction = ref<string | null>(null)
const progressStage = ref(0)
const listRef = ref<HTMLElement | null>(null)
const activeMessage = ref<ChatMessage | null>(null)
const reportOpen = ref(false)
const isNarrow = ref(false)
const progressStages = ref<string[]>(chatStages)
const progressHint = ref(CHAT_HINT)
const labOffer = ref<{ target: string } | null>(null)
const labConsent = ref(false)
const labBusy = ref(false)
const dragOver = ref(false)
const fileInput = ref<HTMLInputElement | null>(null)
const composerRef = ref<HTMLTextAreaElement | null>(null)
let dragDepth = 0

const hasUserMessage = computed(() => messages.value.some((message) => message.role === 'user'))
const hasActiveReport = computed(() => activeMessage.value !== null)

function addMessage(message: Omit<ChatMessage, 'id' | 'time'>): ChatMessage {
  const item: ChatMessage = {
    id: nextId++,
    time: new Date().toLocaleTimeString('uk-UA', { hour: '2-digit', minute: '2-digit' }),
    ...message,
  }
  messages.value.push(item)
  void nextTick(scrollToBottom)
  return item
}

function scrollToBottom(): void {
  const element = listRef.value
  if (element) element.scrollTop = element.scrollHeight
}

function startProgress(stages = chatStages, stepMs = 3000, hint = CHAT_HINT): void {
  progressStages.value = stages
  progressHint.value = hint
  progressStage.value = 0
  progressTimer = setInterval(() => {
    progressStage.value = Math.min(progressStage.value + 1, stages.length - 1)
  }, stepMs)
}

function stopProgress(): void {
  if (progressTimer) clearInterval(progressTimer)
  progressTimer = undefined
}

function openReport(message: ChatMessage): void {
  activeMessage.value = message
  reportOpen.value = true
}

function closeReport(): void {
  reportOpen.value = false
}

function hasReport(message: ChatMessage): boolean {
  return Boolean(message.report || message.auditReport || message.labReport || message.scan)
}

function previewRisk(message: ChatMessage): RiskLevel | null {
  return (
    message.report?.risk_level ??
    message.auditReport?.risk_level ??
    message.labReport?.risk_level ??
    null
  )
}

function previewTitle(message: ChatMessage): string {
  if (message.report) return message.report.summary
  if (message.auditReport) return message.auditReport.summary
  if (message.labReport) return message.labReport.summary
  return 'Результат URLScan'
}

function previewMeta(message: ChatMessage): string {
  if (message.report) {
    return `${message.report.findings.length} знахідок · ${message.report.sources.join(', ')}`
  }
  if (message.auditReport) {
    const failed = message.auditReport.checks.filter((check) => check.status === 'fail').length
    return `${message.auditReport.checks.length} перевірок, проблем: ${failed} · ${message.auditReport.sources.join(', ')}`
  }
  if (message.labReport) {
    const total = message.labReport.total_alerts ?? message.labReport.alerts.length
    return `${total} сповіщень, типів: ${message.labReport.alerts.length} · ZAP`
  }
  return ''
}

function showReport(message: ChatMessage): void {
  if (!hasReport(message)) return
  activeMessage.value = message
  reportOpen.value = !isNarrow.value
}

function applyResponse(response: ChatResponse): void {
  conversationId.value = response.conversation_id
  pendingActions.value = response.pending_actions
  labOffer.value = response.lab_offer ?? null
  labConsent.value = false
  const message = addMessage({
    role: 'assistant',
    text: response.reply,
    report: response.report ?? undefined,
    auditReport: response.audit_report ?? undefined,
    warnings: response.warnings,
    scan: response.scan_result ?? undefined,
    status: response.status,
    target: response.target_display ?? undefined,
  })
  showReport(message)
}

function newId(): string {
  if (typeof crypto !== 'undefined' && 'randomUUID' in crypto) return crypto.randomUUID()
  // http:// on a LAN address has no crypto.randomUUID; a v4 id from Math.random is enough
  // here, because the server only uses it to tell chats of the same user apart.
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (char) => {
    const random = Math.floor(Math.random() * 16)
    return (char === 'x' ? random : (random & 0x3) | 0x8).toString(16)
  })
}

// A file or a scan can open a chat before any text message, so the browser names the chat
// and the server creates it under that id.
function ensureConversationId(): string {
  if (!conversationId.value) conversationId.value = newId()
  return conversationId.value
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} Б`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`
  return `${(bytes / 1024 / 1024).toFixed(1)} МБ`
}

async function handleFile(file: File): Promise<void> {
  if (loading.value) return
  error.value = ''
  pendingActions.value = []
  labOffer.value = null
  addMessage({ role: 'user', text: `Файл: ${file.name} (${formatSize(file.size)})` })
  loading.value = true
  startProgress(
    fileStages,
    2500,
    'Файл не залишає ваш комп’ютер: у VirusTotal іде лише його SHA-256.',
  )
  try {
    const { sha256, magic } = await fingerprintFile(file)
    progressStage.value = 2
    const response = await api.checkFile(
      { sha256, file_name: file.name, size: file.size, magic },
      ensureConversationId(),
    )
    const message = addMessage({
      role: 'assistant',
      text: response.warnings.length
        ? 'Файл перевірено за хешем; частина джерел була недоступна.'
        : 'Файл перевірено за хешем.',
      report: response.report,
      warnings: response.warnings,
      status: response.status,
      target: response.target_display,
      file,
      sha256: response.sha256,
    })
    showReport(message)
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
    stopProgress()
  }
}

function openFilePicker(): void {
  fileInput.value?.click()
}

function pickFile(event: Event): void {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (file) void handleFile(file)
}

function onDragEnter(): void {
  dragDepth += 1
  dragOver.value = true
}

function onDragLeave(): void {
  dragDepth = Math.max(0, dragDepth - 1)
  if (dragDepth === 0) dragOver.value = false
}

function dropFile(event: DragEvent): void {
  dragDepth = 0
  dragOver.value = false
  const file = event.dataTransfer?.files?.[0]
  if (file) void handleFile(file)
}

function pasteFile(event: ClipboardEvent): void {
  const file = event.clipboardData?.files?.[0]
  if (!file) return
  event.preventDefault()
  void handleFile(file)
}

function insertPrompt(text: string): void {
  input.value = text
  void nextTick(() => {
    const element = composerRef.value
    if (!element) return
    element.focus()
    element.setSelectionRange(element.value.length, element.value.length)
  })
}

async function runLabScan(): Promise<void> {
  const offer = labOffer.value
  if (!offer || !labConsent.value || labBusy.value || loading.value) return
  labBusy.value = true
  loading.value = true
  error.value = ''
  startProgress(
    labStages,
    40_000,
    'Активний скан триває 2–4 хвилини. Залиште вкладку відкритою.',
  )
  try {
    const response = await api.labScan(offer.target, true, ensureConversationId())
    labOffer.value = null
    const report = response.report ?? undefined
    const message = addMessage({
      role: 'assistant',
      text: report?.explanation || report?.summary || 'Сканування завершено.',
      labReport: report,
      warnings: response.warnings,
      status: response.status,
      target: response.target_display,
    })
    showReport(message)
  } catch (caught) {
    labOffer.value = null
    const refused = caught instanceof ApiError && (caught.status === 403 || caught.status === 428)
    addMessage({
      role: 'assistant',
      text: errorMessage(caught),
      status: refused ? 'refused' : 'failed',
    })
  } finally {
    labBusy.value = false
    loading.value = false
    stopProgress()
  }
}

function declineLabOffer(): void {
  labOffer.value = null
  addMessage({ role: 'assistant', text: 'Добре, сканування не запускаю.' })
}

async function send(text?: string): Promise<void> {
  const content = (text ?? input.value).trim()
  if (!content || loading.value) return
  error.value = ''
  input.value = ''
  pendingActions.value = []
  addMessage({ role: 'user', text: content })
  loading.value = true
  startProgress()
  try {
    const response = await api.chat(content, conversationId.value)
    applyResponse(response)
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
    stopProgress()
  }
}

async function confirmAction(id: string): Promise<void> {
  if (busyAction.value) return
  busyAction.value = id
  error.value = ''
  try {
    const response = await api.confirmAction(id)
    applyResponse(response)
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    busyAction.value = null
  }
}

async function cancelAction(id: string): Promise<void> {
  if (busyAction.value) return
  busyAction.value = id
  error.value = ''
  try {
    const wasPolling = pendingActions.value.some(
      (action) => action.id === id && action.state === 'polling',
    )
    await api.cancelAction(id)
    pendingActions.value = pendingActions.value.filter((action) => action.id !== id)
    addMessage({
      role: 'assistant',
      text: wasPolling
        ? 'Добре, не чекаю на результат. Посилання вже було надіслано на сканування, але до звіту результат не додано.'
        : 'Дію скасовано. Посилання не надсилалося.',
    })
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    busyAction.value = null
  }
}

function resetChat(): void {
  if (loading.value) return
  stopProgress()
  messages.value = []
  nextId = 1
  conversationId.value = null
  pendingActions.value = []
  activeMessage.value = null
  reportOpen.value = false
  labOffer.value = null
  labConsent.value = false
  dragOver.value = false
  dragDepth = 0
  error.value = ''
  input.value = ''
  addMessage({ role: 'assistant', text: greeting })
}

function handleKeydown(event: KeyboardEvent): void {
  if (event.key === 'Enter' && !event.shiftKey) {
    event.preventDefault()
    void send()
  }
}

function statusLabel(status?: RunStatus): string {
  const labels: Partial<Record<RunStatus, string>> = {
    partial: 'Частковий результат',
    awaiting_consent: 'Потрібна згода',
    budget_exceeded: 'Ліміт перевірок',
    refused: 'Відхилено',
    failed: 'Помилка',
  }
  return status ? labels[status] ?? status : ''
}

function printReport(): void {
  window.print()
}

function onMediaChange(event: MediaQueryListEvent): void {
  isNarrow.value = event.matches
}

onMounted(() => {
  mediaQuery = window.matchMedia('(max-width: 1040px)')
  isNarrow.value = mediaQuery.matches
  mediaQuery.addEventListener('change', onMediaChange)
  addMessage({ role: 'assistant', text: greeting })
})

onUnmounted(() => {
  stopProgress()
  mediaQuery?.removeEventListener('change', onMediaChange)
})
</script>

<template>
  <section
    class="chat-page"
    @dragenter.prevent="onDragEnter"
    @dragover.prevent
    @dragleave.prevent="onDragLeave"
    @drop.prevent="dropFile"
  >
    <div v-if="dragOver" class="drop-overlay" aria-hidden="true">
      <strong>Відпустіть файл, щоб перевірити</strong>
      <span>Файл не залишає ваш комп’ютер: у VirusTotal іде лише його SHA-256.</span>
    </div>

    <header v-if="!hasUserMessage" class="chat-hero">
      <div class="chat-hero-copy">
        <p class="eyebrow">Перевірка кіберзагроз</p>
        <h1>Чим можу допомогти?</h1>
        <p class="muted">
          Посилання, сайт, домен, пошта у витоках, нікнейм, підозріле повідомлення або файл.
          Аудит і повне сканування сайту — теж звідси. Нове сканування — лише після вашої
          згоди.
        </p>
        <div class="hero-tags">
          <span class="hero-tag">URL і домени</span>
          <span class="hero-tag">Витоки пошти</span>
          <span class="hero-tag">Публічні акаунти</span>
          <span class="hero-tag">Фішинг у повідомленнях</span>
          <span class="hero-tag">Файли</span>
          <span class="hero-tag">Аудит сайту</span>
          <span class="hero-tag">Повне сканування</span>
        </div>
        <div class="hero-actions">
          <RouterLink class="hero-cta" to="/tips">
            Поради з кібергігієни <span aria-hidden="true">→</span>
          </RouterLink>
          <span class="hero-note">Без паролів, без зайвих даних, з поясненням ризику</span>
        </div>
      </div>
      <div class="hero-orbit" aria-hidden="true">
        <span class="orbit-ring orbit-ring-a"></span>
        <span class="orbit-ring orbit-ring-b"></span>
        <span class="orbit-core">CW</span>
      </div>
    </header>

    <section v-if="!hasUserMessage" class="home-start" aria-label="Швидкий старт">
      <button
        class="start-card"
        type="button"
        :disabled="loading"
        @click="send('Чи безпечно переходити за https://privat-bank24.com/login?')"
      >
        <span class="start-icon" aria-hidden="true">↗</span>
        <strong>Перевірити посилання</strong>
        <span>Домен, HTTPS, репутація та схожість на підробку бренду.</span>
        <span class="start-arrow">Почати перевірку →</span>
      </button>
      <button
        class="start-card"
        type="button"
        :disabled="loading"
        @click="send('Перевір мою пошту test@hibp-integration-tests.com на витоки')"
      >
        <span class="start-icon" aria-hidden="true">@</span>
        <strong>Перевірити пошту</strong>
        <span>Відомі витоки, дати, типи даних і що змінити першим.</span>
        <span class="start-arrow">Перевірити витоки →</span>
      </button>
      <button
        class="start-card"
        type="button"
        :disabled="loading"
        @click="send('Перевір нікнейм soxoj і покажи публічні акаунти')"
      >
        <span class="start-icon" aria-hidden="true">#</span>
        <strong>Перевірити нікнейм</strong>
        <span>Публічні профілі на популярних сайтах і цифровий слід.</span>
        <span class="start-arrow">Знайти акаунти →</span>
      </button>
      <button class="start-card" type="button" :disabled="loading" @click="openFilePicker">
        <span class="start-icon" aria-hidden="true">+</span>
        <strong>Перевірити файл</strong>
        <span>Чи не програма під виглядом документа і чи відомий файл антивірусам.</span>
        <span class="start-arrow">Вибрати файл →</span>
      </button>
      <button
        class="start-card"
        type="button"
        :disabled="loading"
        @click="insertPrompt('Зроби аудит сайту https://')"
      >
        <span class="start-icon" aria-hidden="true">⌂</span>
        <strong>Аудит сайту</strong>
        <span>Заголовки безпеки, HTTPS, DNS і приватність — без атак.</span>
        <span class="start-arrow">Почати аудит →</span>
      </button>
      <RouterLink class="start-card" to="/tips">
        <span class="start-icon" aria-hidden="true">✦</span>
        <strong>Захистити себе</strong>
        <span>Паролі, 2FA, фішинг, шахрайство та безпека застосунків.</span>
        <span class="start-arrow">Відкрити поради →</span>
      </RouterLink>
    </section>

    <div class="chat-shell" :class="{ 'with-report': hasActiveReport && reportOpen }">
      <section class="chat-main" :class="{ 'chat-main-empty': !hasUserMessage }">
        <div v-if="hasUserMessage" class="chat-topbar no-print">
          <div class="chat-topbar-title">
            <strong>CyberWatch</strong>
            <span class="muted small">Розмова</span>
          </div>
          <div class="chat-topbar-actions">
            <button
              v-if="hasActiveReport && !reportOpen"
              class="secondary-button"
              type="button"
              @click="reportOpen = true"
            >
              Звіт
            </button>
            <button class="link-button" type="button" @click="resetChat">Новий чат</button>
          </div>
        </div>

        <div ref="listRef" class="chat-log" aria-live="polite">
          <article
            v-for="message in messages"
            :key="message.id"
            class="message"
            :class="message.role"
          >
            <div
              v-if="
                message.text ||
                message.warnings?.length ||
                (message.status && message.status !== 'completed')
              "
              class="message-bubble"
            >
              <p v-if="message.text" class="message-text">{{ message.text }}</p>
              <span
                v-if="message.status && message.status !== 'completed'"
                class="run-status"
                :class="`run-status-${message.status}`"
              >
                {{ statusLabel(message.status) }}
              </span>
              <details v-if="message.warnings?.length" class="warning-box warning-details">
                <summary>Частина джерел недоступна ({{ message.warnings.length }})</summary>
                <ul class="warning-list">
                  <li v-for="(warning, index) in message.warnings" :key="index">{{ warning }}</li>
                </ul>
              </details>
            </div>

            <div v-if="hasReport(message)" class="report-preview no-print">
              <RiskBadge
                v-if="previewRisk(message)"
                :level="previewRisk(message) ?? 'unknown'"
                compact
              />
              <div class="report-preview-copy">
                <strong>{{ previewTitle(message) }}</strong>
                <span v-if="previewMeta(message)" class="muted small">{{ previewMeta(message) }}</span>
              </div>
              <button class="link-button" type="button" @click="openReport(message)">
                Відкрити звіт →
              </button>
            </div>

            <span class="message-time">{{ message.time }}</span>
          </article>

          <article v-if="loading" class="message assistant">
            <div class="message-bubble progress-bubble">
              <span class="spinner" aria-hidden="true"></span>
              <div>
                <p>{{ progressStages[progressStage] }}</p>
                <div class="progress-track">
                  <span :style="{ width: `${(progressStage + 1) * 25}%` }"></span>
                </div>
                <p class="muted small">{{ progressHint }}</p>
              </div>
            </div>
          </article>
        </div>

        <div v-if="pendingActions.length" class="consent-stack no-print">
          <ConsentCard
            v-for="action in pendingActions"
            :key="action.id"
            :action="action"
            :busy="busyAction === action.id"
            @confirm="confirmAction"
            @cancel="cancelAction"
          />
        </div>

        <article v-if="labOffer" class="consent-card lab-offer no-print">
          <header class="consent-head">
            <span class="consent-icon" aria-hidden="true">⚡</span>
            <div>
              <p class="eyebrow">Потрібне підтвердження</p>
              <h3>Запустити повне сканування?</h3>
            </div>
          </header>
          <p class="consent-target">{{ labOffer.target }}</p>
          <p class="consent-explanation">
            ZAP надішле сайту тестові запити: SQL-ін’єкції, XSS, обхід шляхів. Це активна дія —
            виконуйте її лише для сайту, на який маєте письмовий дозвіл власника. Триває 2–4
            хвилини; результат збережеться в історії та в цьому чаті.
          </p>
          <label class="lab-consent">
            <input v-model="labConsent" type="checkbox" :disabled="labBusy" />
            <span>Підтверджую, що маю дозвіл власника на активне сканування цього сайту.</span>
          </label>
          <div class="button-row">
            <button
              class="primary-button"
              type="button"
              :disabled="!labConsent || labBusy"
              @click="runLabScan"
            >
              {{ labBusy ? 'ZAP сканує…' : 'Запустити сканування' }}
            </button>
            <button class="secondary-button" type="button" :disabled="labBusy" @click="declineLabOffer">
              Не запускати
            </button>
          </div>
        </article>

        <p v-if="error" class="error" role="alert">{{ error }}</p>

        <details v-if="hasUserMessage" class="quick-actions no-print">
          <summary>Швидкі приклади</summary>
          <div class="quick-actions-grid">
            <button
              v-for="example in examples"
              :key="example.label"
              class="quick-action"
              type="button"
              :disabled="loading"
              @click="send(example.text)"
            >
              <span class="quick-icon" aria-hidden="true">{{ example.icon }}</span>
              <span class="quick-copy">
                <strong>{{ example.label }}</strong>
                <span>{{ example.text }}</span>
              </span>
            </button>
          </div>
        </details>

        <form class="composer no-print" @submit.prevent="send()">
          <input
            ref="fileInput"
            class="sr-only"
            type="file"
            tabindex="-1"
            aria-hidden="true"
            @change="pickFile"
          />
          <button
            class="attach-button"
            type="button"
            :disabled="loading"
            title="Перевірити файл"
            aria-label="Перевірити файл"
            @click="openFilePicker"
          >
            +
          </button>
          <label class="sr-only" for="chat-input">Повідомлення</label>
          <textarea
            id="chat-input"
            ref="composerRef"
            v-model="input"
            rows="2"
            maxlength="8000"
            placeholder="Вставте посилання, текст SMS, поставте питання або перетягніть файл…"
            :disabled="loading"
            @keydown="handleKeydown"
            @paste="pasteFile"
          ></textarea>
          <button class="primary-button send-button" type="submit" :disabled="loading || !input.trim()">
            {{ loading ? 'Перевіряю…' : 'Надіслати' }}
          </button>
        </form>
        <div class="composer-tools no-print">
          <button class="tool-chip" type="button" :disabled="loading" @click="openFilePicker">
            + Файл
          </button>
          <button
            class="tool-chip"
            type="button"
            :disabled="loading"
            @click="insertPrompt('Зроби аудит сайту https://')"
          >
            ⌂ Аудит сайту
          </button>
          <button
            class="tool-chip"
            type="button"
            :disabled="loading"
            @click="insertPrompt('Запусти повне сканування https://')"
          >
            ⚡ Повне сканування
          </button>
          <span class="muted small composer-hint">
            Enter — надіслати, Shift+Enter — новий рядок. Не вводьте справжні паролі та коди.
          </span>
        </div>
      </section>

      <div v-if="reportOpen && isNarrow" class="report-backdrop" @click="closeReport"></div>

      <aside v-if="activeMessage && reportOpen" class="report-panel" aria-label="Звіт">
        <div class="report-panel-head">
          <div>
            <p class="eyebrow">Звіт</p>
            <h2>{{ activeMessage.target || 'Результат перевірки' }}</h2>
          </div>
          <div class="report-panel-actions no-print">
            <button class="link-button" type="button" @click="printReport">Надрукувати</button>
            <button class="link-button" type="button" @click="closeReport">Закрити</button>
          </div>
        </div>

        <UsernameCard
          v-if="activeMessage.report?.account_source"
          :report="activeMessage.report"
          :target="activeMessage.target"
        />
        <BreachCard
          v-else-if="activeMessage.report?.breach_source"
          :report="activeMessage.report"
          :target="activeMessage.target"
        />
        <ReportCard v-else-if="activeMessage.report" :report="activeMessage.report" />
        <AuditReportCard
          v-if="activeMessage.auditReport"
          :report="activeMessage.auditReport"
          :target="activeMessage.target"
        />
        <LabReportCard
          v-if="activeMessage.labReport"
          :report="activeMessage.labReport"
          :target="activeMessage.target"
        />
        <ScanResultCard v-if="activeMessage.scan" :scan="activeMessage.scan" />
        <p v-if="activeMessage.sha256" class="muted small break-all no-print">
          SHA-256: <code>{{ activeMessage.sha256 }}</code> ·
          <a
            :href="`https://www.virustotal.com/gui/file/${activeMessage.sha256}`"
            target="_blank"
            rel="noopener noreferrer"
            >відкрити у VirusTotal</a
          >
        </p>
        <FileDeepCheck
          v-if="activeMessage.file"
          class="no-print"
          :file="activeMessage.file"
          :conversation-id="conversationId"
        />
        <p v-if="!hasReport(activeMessage)" class="muted">
          Для цього повідомлення немає окремого звіту.
        </p>
      </aside>
    </div>
  </section>
</template>

<style scoped>
.chat-page {
  width: 100%;
  margin: 0 auto;
}

.chat-shell {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}

.chat-shell.with-report {
  grid-template-columns: minmax(0, 1fr) minmax(380px, 34%);
}

.chat-main {
  display: flex;
  flex-direction: column;
  min-height: 0;
  height: clamp(600px, calc(100dvh - 130px), 1100px);
  padding: 16px 18px;
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  background: var(--card);
  box-shadow: var(--shadow);
}

.chat-main-empty {
  height: auto;
  min-height: 0;
}

.chat-main-empty .chat-log {
  max-height: 300px;
}

.chat-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 2px 10px;
  border-bottom: 1px solid var(--line);
}

.chat-topbar-title {
  display: flex;
  align-items: baseline;
  gap: 8px;
  min-width: 0;
}

.chat-topbar-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 0 0 auto;
}

.chat-main .chat-log {
  flex: 1;
  min-height: 0;
  max-height: none;
  overflow-y: auto;
  scrollbar-gutter: stable;
  padding: 12px 2px;
}

.chat-main-empty .chat-log {
  flex: 0 1 auto;
  min-height: 0;
}

.chat-main .composer {
  flex: 0 0 auto;
  margin-top: 8px;
}

.quick-actions {
  flex: 0 0 auto;
  display: block;
  margin: 4px 0 8px;
  padding: 8px 12px;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--paper-2);
}

.quick-actions summary {
  cursor: pointer;
  color: var(--ink-2);
  font-size: 0.85rem;
}

.quick-actions-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px;
  margin-top: 8px;
  max-height: 180px;
  overflow-y: auto;
}

.quick-actions .quick-action {
  font-size: 0.82rem;
  padding: 7px 9px;
}

.report-preview {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  flex-wrap: wrap;
  max-width: min(680px, 92%);
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-left: 3px solid var(--signal);
  border-radius: var(--radius);
  background: var(--paper-2);
}

.report-preview-copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1;
}

.report-preview .link-button {
  margin-left: auto;
  white-space: nowrap;
}

.chat-main .message .message-bubble {
  max-width: min(820px, 94%);
}

.chat-main .chat-log {
  padding: 14px 6px 12px;
}

.report-panel {
  position: sticky;
  top: 88px;
  max-height: calc(100dvh - 104px);
  overflow-y: auto;
  padding: 22px 24px;
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  background: var(--card);
  box-shadow: var(--shadow);
}

.report-panel-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 12px;
  margin-bottom: 4px;
  border-bottom: 1px solid var(--line);
}

.report-panel-head h2 {
  margin: 2px 0 0;
  font-size: 1.15rem;
  word-break: break-all;
}

.report-panel-actions {
  display: flex;
  gap: 8px;
  flex: 0 0 auto;
}

.report-panel :deep(.report-card) {
  border: 0;
  box-shadow: none;
  padding: 0;
  width: 100%;
}

.report-panel :deep(.report-head h2) {
  font-size: 1.15rem;
  letter-spacing: -0.01em;
}

.report-panel :deep(.report-summary) {
  font-size: 0.95rem;
}

.report-panel :deep(.report-section h3) {
  margin-top: 10px;
}

.report-panel :deep(.report-print) {
  display: none;
}

.report-backdrop {
  display: none;
}

.attach-button {
  flex: 0 0 auto;
  width: 40px;
  height: 40px;
  border: 1px solid var(--line);
  border-radius: 12px;
  background: var(--paper-2);
  color: var(--ink-2);
  font-size: 1.4rem;
  line-height: 1;
  cursor: pointer;
}

.attach-button:hover:not(:disabled) {
  border-color: var(--line-strong);
  color: var(--ink);
}

.attach-button:disabled {
  opacity: 0.5;
  cursor: default;
}

.composer-tools {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin: 6px 2px 0;
}

.composer-tools .composer-hint {
  margin: 0 0 0 auto;
}

.tool-chip {
  padding: 5px 10px;
  border: 1px solid var(--line);
  border-radius: 999px;
  background: var(--paper-2);
  color: var(--ink-2);
  font-size: 0.8rem;
  cursor: pointer;
}

.tool-chip:hover:not(:disabled) {
  border-color: var(--line-strong);
  color: var(--ink);
}

.tool-chip:disabled {
  opacity: 0.5;
  cursor: default;
}

.lab-offer {
  margin-top: 8px;
}

.lab-consent {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  margin: 10px 0 12px;
  font-size: 0.9rem;
}

.lab-consent input {
  margin-top: 3px;
}

.drop-overlay {
  position: fixed;
  inset: 0;
  z-index: 70;
  display: grid;
  place-content: center;
  gap: 6px;
  padding: 24px;
  text-align: center;
  background: rgba(255, 253, 246, 0.92);
  border: 3px dashed var(--signal);
  pointer-events: none;
}

@media (max-width: 1040px) {
  .chat-shell.with-report {
    grid-template-columns: 1fr;
  }

  .chat-main {
    height: calc(100dvh - 130px);
    min-height: 420px;
  }

  .report-panel {
    position: fixed;
    inset: 10px;
    z-index: 60;
    max-height: calc(100dvh - 20px);
    overflow-y: auto;
    padding: 16px;
  }

  .report-backdrop {
    display: block;
    position: fixed;
    inset: 0;
    z-index: 55;
    background: rgba(22, 22, 19, 0.5);
  }
}

@media (max-width: 640px) {
  .quick-actions-grid {
    grid-template-columns: 1fr;
  }

  .report-preview {
    max-width: 100%;
  }

  .report-preview .link-button {
    margin-left: 0;
  }

  .chat-topbar-title .muted {
    display: none;
  }

  .composer-tools .composer-hint {
    display: none;
  }
}

@media print {
  .chat-shell {
    display: block;
  }

  .chat-main,
  .chat-topbar,
  .chat-hero,
  .home-start,
  .quick-actions,
  .composer,
  .composer-hint,
  .report-backdrop,
  .report-panel-actions {
    display: none !important;
  }

  .report-panel {
    position: static;
    display: block !important;
    max-height: none;
    overflow: visible;
    width: 100%;
    padding: 0;
    border: 0;
    box-shadow: none;
  }

  .report-panel-head {
    border-bottom: 0;
  }

  .report-panel :deep(.report-card) {
    border: 0 !important;
    box-shadow: none !important;
    padding: 0 !important;
  }
}
</style>
