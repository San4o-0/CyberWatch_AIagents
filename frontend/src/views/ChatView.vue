<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'

import { api, errorMessage } from '../api/client'
import type { ChatResponse, PendingAction, Report, RunStatus, ScanResult } from '../api/types'
import BreachCard from '../components/BreachCard.vue'
import ConsentCard from '../components/ConsentCard.vue'
import ReportCard from '../components/ReportCard.vue'
import RiskBadge from '../components/RiskBadge.vue'
import ScanResultCard from '../components/ScanResult.vue'
import UsernameCard from '../components/UsernameCard.vue'

interface ChatMessage {
  id: number
  role: 'user' | 'assistant'
  text: string
  time: string
  report?: Report
  warnings?: string[]
  scan?: ScanResult
  status?: RunStatus
  target?: string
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
]

const progressStages = [
  'Аналізую запит…',
  'Перевіряю домен і посилання…',
  'Читаю дані зовнішніх сервісів…',
  'Формую звіт і поради…',
]

const greeting =
  'Вітаю! Надішліть посилання, домен, адресу пошти, нікнейм або текст підозрілого повідомлення. Я перевірю доступні джерела й поясню результат простими словами.'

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

function startProgress(): void {
  progressStage.value = 0
  progressTimer = setInterval(() => {
    progressStage.value = Math.min(progressStage.value + 1, progressStages.length - 1)
  }, 3000)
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

function applyResponse(response: ChatResponse): void {
  conversationId.value = response.conversation_id
  pendingActions.value = response.pending_actions
  const message = addMessage({
    role: 'assistant',
    text: response.reply,
    report: response.report ?? undefined,
    warnings: response.warnings,
    scan: response.scan_result ?? undefined,
    status: response.status,
    target: response.target_display ?? undefined,
  })
  if (message.report || message.scan) {
    activeMessage.value = message
    reportOpen.value = !isNarrow.value
  }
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
  mediaQuery = window.matchMedia('(max-width: 960px)')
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
  <section class="chat-page">
    <header v-if="!hasUserMessage" class="chat-hero">
      <div class="chat-hero-copy">
        <p class="eyebrow">Перевірка кіберзагроз</p>
        <h1>Чим можу допомогти?</h1>
        <p class="muted">
          Посилання, сайт, домен, пошта у витоках, нікнейм або підозріле повідомлення.
          Нове сканування — лише після вашої згоди.
        </p>
        <div class="hero-tags">
          <span class="hero-tag">URL і домени</span>
          <span class="hero-tag">Витоки пошти</span>
          <span class="hero-tag">Публічні акаунти</span>
          <span class="hero-tag">Фішинг у повідомленнях</span>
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

            <div v-if="message.report || message.scan" class="report-preview no-print">
              <RiskBadge v-if="message.report" :level="message.report.risk_level" compact />
              <div class="report-preview-copy">
                <strong v-if="message.report">{{ message.report.summary }}</strong>
                <span v-if="message.report" class="muted small">
                  {{ message.report.findings.length }} знахідок · {{ message.report.sources.join(', ') }}
                </span>
                <strong v-else>Результат URLScan</strong>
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
                <p class="muted small">Зазвичай це займає до 15 секунд, зі скануванням — до 90.</p>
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
          <label class="sr-only" for="chat-input">Повідомлення</label>
          <textarea
            id="chat-input"
            v-model="input"
            rows="2"
            maxlength="8000"
            placeholder="Вставте посилання, текст SMS або поставте питання…"
            :disabled="loading"
            @keydown="handleKeydown"
          ></textarea>
          <button class="primary-button send-button" type="submit" :disabled="loading || !input.trim()">
            {{ loading ? 'Перевіряю…' : 'Надіслати' }}
          </button>
        </form>
        <p class="muted small composer-hint no-print">
          Enter — надіслати, Shift+Enter — новий рядок. Не вводьте справжні паролі та коди.
        </p>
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
        <ScanResultCard v-if="activeMessage.scan" :scan="activeMessage.scan" />
        <p v-if="!activeMessage.report && !activeMessage.scan" class="muted">
          Для цього повідомлення немає окремого звіту.
        </p>
      </aside>
    </div>
  </section>
</template>

<style scoped>
.chat-page {
  width: min(1240px, 100%);
  margin: 0 auto;
}

.chat-shell {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 18px;
  align-items: start;
}

.chat-shell.with-report {
  grid-template-columns: minmax(0, 1fr) minmax(340px, 400px);
}

.chat-main {
  display: flex;
  flex-direction: column;
  min-height: 0;
  height: min(72vh, 820px);
  padding: 14px;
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

.report-panel {
  position: sticky;
  top: 88px;
  max-height: calc(100vh - 110px);
  overflow-y: auto;
  padding: 18px;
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

@media (max-width: 960px) {
  .chat-shell.with-report {
    grid-template-columns: 1fr;
  }

  .chat-main {
    height: calc(100dvh - 150px);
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
