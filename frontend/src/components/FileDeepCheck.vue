<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'

import { api, errorMessage } from '../api/client'
import type { FileJob, FileOptions } from '../api/types'

// The options and the start button live in the report panel; the result itself is posted
// to the chat through the `job` event (on start and on every poll), where there is room.
const props = defineProps<{ file: File; conversationId?: string | null }>()
const emit = defineEmits<{ job: [job: FileJob] }>()

const POLL_MS = 10_000
const MAX_POLL_MS = 25 * 60 * 1000

const options = ref<FileOptions | null>(null)
const sendVirustotal = ref(false)
const sendTriage = ref(false)
const job = ref<FileJob | null>(null)
const uploading = ref(false)
const error = ref('')
let timer: ReturnType<typeof setTimeout> | undefined
let startedAt = 0

const tooLarge = computed(
  () => options.value !== null && props.file.size > options.value.max_upload_mb * 1024 * 1024,
)
const canStart = computed(
  () =>
    Boolean(options.value?.analyzer) &&
    !tooLarge.value &&
    !uploading.value &&
    job.value?.status !== 'running',
)

function stopPolling(): void {
  if (timer) clearTimeout(timer)
  timer = undefined
}

function schedulePoll(): void {
  const current = job.value
  if (!current || current.status !== 'running' || Date.now() - startedAt > MAX_POLL_MS) return
  timer = setTimeout(async () => {
    try {
      job.value = await api.fileJob(current.id)
      emit('job', job.value)
    } catch (caught) {
      error.value = errorMessage(caught)
    }
    schedulePoll()
  }, POLL_MS)
}

async function start(): Promise<void> {
  if (!canStart.value) return
  uploading.value = true
  error.value = ''
  job.value = null
  stopPolling()
  try {
    job.value = await api.analyzeFile(
      props.file,
      sendVirustotal.value,
      sendTriage.value,
      props.conversationId ?? undefined,
    )
    emit('job', job.value)
    startedAt = Date.now()
    schedulePoll()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    uploading.value = false
  }
}

watch(
  () => props.file,
  () => {
    stopPolling()
    job.value = null
    error.value = ''
  },
)

onMounted(async () => {
  try {
    options.value = await api.fileOptions()
  } catch {
    options.value = { max_upload_mb: 32, virustotal: false, triage: false, analyzer: false }
  }
})

onUnmounted(stopPolling)
</script>

<template>
  <section class="deep-check">
    <h3>Глибока перевірка</h3>
    <p class="muted">
      Файл буде завантажено на сервер CyberWatch. Його розпакують і розберуть без запуску в
      ізольованому контейнері без доступу в інтернет, а потім одразу видалять. Результат
      з'явиться в чаті.
    </p>

    <label class="check-option">
      <input
        v-model="sendVirustotal"
        type="checkbox"
        :disabled="!options?.virustotal || uploading"
      />
      <span>
        <strong>Надіслати у VirusTotal</strong> — перевірка приблизно 70 антивірусами. Файл стане
        доступним VirusTotal і його клієнтам, тож не надсилайте особисті документи.
        <template v-if="options && !options.virustotal"> Недоступно: немає ключа VirusTotal.</template>
      </span>
    </label>

    <!-- The sandbox needs a key that tria.ge only grants with a researcher licence: the
         option appears once the key is there, instead of a permanently disabled checkbox. -->
    <label v-if="options?.triage" class="check-option">
      <input v-model="sendTriage" type="checkbox" :disabled="uploading" />
      <span>
        <strong>Запустити в пісочниці Triage</strong> — файл відкриють в ізольованій віртуальній
        машині й запишуть, що він робить. У безкоштовній пісочниці tria.ge файл і звіт
        <strong>бачать усі, і видалити їх не можна</strong> — не надсилайте особисті документи.
      </span>
    </label>

    <p v-if="tooLarge" class="error">Файл більший за {{ options?.max_upload_mb }} МБ.</p>
    <p v-if="options && !options.analyzer" class="error">Аналізатор файлів зараз недоступний.</p>

    <button class="primary-button" type="button" :disabled="!canStart" @click="start">
      {{ uploading ? 'Завантажую і розбираю…' : 'Завантажити і перевірити' }}
    </button>

    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="job" class="status-banner" :class="job.status === 'running' ? 'status-warn' : 'status-ok'">
      {{
        job.status === 'running'
          ? 'Сервіси ще аналізують файл — повідомлення в чаті оновиться само.'
          : 'Готово: результат у чаті та в історії.'
      }}
    </p>
  </section>
</template>
