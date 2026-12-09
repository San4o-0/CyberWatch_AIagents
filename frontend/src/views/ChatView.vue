<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'

import { api, errorMessage } from '../api/client'
import type { ChatResponse, PendingAction, Report, RunStatus, ScanResult } from '../api/types'
import BreachCard from '../components/BreachCard.vue'
import ConsentCard from '../components/ConsentCard.vue'
import ReportCard from '../components/ReportCard.vue'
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

let nextId = 1
let progressTimer: ReturnType<typeof setInterval> | undefined

const messages = ref<ChatMessage[]>([])
const input = ref('')
const loading = ref(false)
const error = ref('')
const conversationId = ref<string | null>(null)
const pendingActions = ref<PendingAction[]>([])
const busyAction = ref<string | null>(null)
const progressStage = ref(0)
const listRef = ref<HTMLElement | null>(null)

const hasUserMessage = computed(() => messages.value.some((message) => message.role === 'user'))

function addMessage(message: Omit<ChatMessage, 'id' | 'time'>): void {
  messages.value.push({
    id: nextId++,
    time: new Date().toLocaleTimeString('uk-UA', { hour: '2-digit', minute: '2-digit' }),
    ...message,
  })
  void nextTick(scrollToBottom)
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

function applyResponse(response: ChatResponse): void {
  conversationId.value = response.conversation_id
  pendingActions.value = response.pending_actions
  addMessage({
    role: 'assistant',
    text: response.reply,
    report: response.report ?? undefined,
    warnings: response.warnings,
    scan: response.scan_result ?? undefined,
    status: response.status,
    target: response.target_display ?? undefined,
  })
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

onMounted(() => {
  addMessage({
    role: 'assistant',
    text: 'Вітаю! Надішліть посилання, домен, адресу пошти, нікнейм або текст підозрілого повідомлення. Я перевірю доступні джерела й поясню результат простими словами.',
  })
})

onUnmounted(stopProgress)
</script>

<template>
  <section class="chat-layout">
    <header class="chat-hero">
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
          <span class="hero-tag">Локальний ZAP</span>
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
        <UsernameCard
          v-if="message.report?.account_source"
          :report="message.report"
          :target="message.target"
        />
        <BreachCard
          v-else-if="message.report?.breach_source"
          :report="message.report"
          :target="message.target"
        />
        <ReportCard v-else-if="message.report" :report="message.report" />
        <ScanResultCard v-if="message.scan" :scan="message.scan" />
        <span class="message-time">{{ message.time }}</span>
      </article>

      <article v-if="loading" class="message assistant">
        <div class="message-bubble progress-bubble">
          <span class="spinner" aria-hidden="true"></span>
          <div>
            <p>{{ progressStages[progressStage] }}</p>
            <div class="progress-track"><span :style="{ width: `${(progressStage + 1) * 25}%` }"></span></div>
            <p class="muted small">Зазвичай це займає до 15 секунд, зі скануванням — до 90.</p>
          </div>
        </div>
      </article>
    </div>

    <div v-if="pendingActions.length" class="consent-stack">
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

    <div v-if="hasUserMessage" class="quick-actions no-print">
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

    <form class="composer" @submit.prevent="send()">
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
    <p class="muted small composer-hint">
      Enter — надіслати, Shift+Enter — новий рядок. Не вводьте справжні паролі та коди.
    </p>
  </section>
</template>
