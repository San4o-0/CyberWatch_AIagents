<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'

import { api, errorMessage } from '../api/client'
import type { FileJob, FileOptions } from '../api/types'
import ReportCard from './ReportCard.vue'

// conversationId: the chat the file was dropped into, so the deep result stays there too.
const props = defineProps<{ file: File; conversationId?: string | null }>()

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

const stateLabels: Record<string, string> = {
  known: 'вже відомий VirusTotal',
  uploading: 'надсилається…',
  queued: 'аналізується…',
  completed: 'готово',
  submitted: 'запускається в ізольованій VM…',
  reported: 'готово',
  failed: 'помилка',
  timeout: 'не встиг',
}

function stateText(state: string | null, requested: boolean): string {
  if (!requested) return 'не надсилався'
  return state ? (stateLabels[state] ?? state) : '—'
}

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
      ізольованому контейнері без доступу в інтернет, а потім одразу видалять.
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

    <label class="check-option">
      <input v-model="sendTriage" type="checkbox" :disabled="!options?.triage || uploading" />
      <span>
        <strong>Запустити в пісочниці Triage</strong> — файл відкриють в ізольованій віртуальній
        машині й запишуть, що він робить. У безкоштовній пісочниці tria.ge файл і звіт
        <strong>бачать усі, і видалити їх не можна</strong> — не надсилайте особисті документи.
        <template v-if="options && !options.triage">
          Недоступно: додайте <code>TRIAGE_API_KEY</code> у <code>mcp.env</code>.
        </template>
      </span>
    </label>

    <p v-if="tooLarge" class="error">Файл більший за {{ options?.max_upload_mb }} МБ.</p>
    <p v-if="options && !options.analyzer" class="error">Аналізатор файлів зараз недоступний.</p>

    <button class="primary-button" type="button" :disabled="!canStart" @click="start">
      {{ uploading ? 'Завантажую і розбираю…' : 'Завантажити і перевірити' }}
    </button>

    <p v-if="error" class="error" role="alert">{{ error }}</p>

    <template v-if="job">
      <p v-if="job.reused" class="status-banner status-warn">
        Цей файл ви вже перевіряли протягом години — показуємо ту саму перевірку, повторно
        нікуди не надсилаємо.
      </p>
      <p class="status-banner" :class="job.status === 'running' ? 'status-warn' : 'status-ok'">
        {{
          job.status === 'running'
            ? 'Сервіси ще аналізують файл — результат оновиться сам.'
            : 'Глибоку перевірку завершено. Результат збережено в історії.'
        }}
      </p>

      <dl class="deep-facts">
        <div v-if="job.static.pe">
          <dt>Програма</dt>
          <dd>
            {{ job.static.pe.machine }},
            {{ job.static.pe.signed ? 'має цифровий підпис' : 'без цифрового підпису' }}
            <template v-if="job.static.pe.packed">, запакована</template>
          </dd>
        </div>
        <div v-if="job.static.archive">
          <dt>Архів</dt>
          <dd>
            {{ job.static.archive.format }}, файлів:
            {{ job.static.archive.members_total ?? job.static.members.length }}
            <template v-if="job.static.archive.encrypted">
              , захищений паролем
              <template v-if="job.static.archive.password_used">
                «{{ job.static.archive.password_used }}»
              </template>
            </template>
          </dd>
        </div>
        <div>
          <dt>VirusTotal</dt>
          <dd>
            {{ stateText(job.virustotal.state, job.virustotal.requested) }}
            <template v-if="job.virustotal.malicious !== null">
              · шкідливим вважають: {{ job.virustotal.malicious }}
            </template>
            ·
            <a :href="job.virustotal.permalink" target="_blank" rel="noopener noreferrer">звіт</a>
          </dd>
        </div>
        <div>
          <dt>Пісочниця Triage</dt>
          <dd>
            {{ stateText(job.triage.state, job.triage.requested) }}
            <template v-if="job.triage.score !== null"> · оцінка {{ job.triage.score }}/10</template>
            <template v-if="job.triage.permalink">
              ·
              <a :href="job.triage.permalink" target="_blank" rel="noopener noreferrer">звіт</a>
            </template>
          </dd>
        </div>
      </dl>

      <details v-if="job.static.members.length" class="deep-members">
        <summary>Вміст архіву ({{ job.static.members.length }})</summary>
        <ul>
          <li v-for="member in job.static.members" :key="member.sha256 ?? member.name">
            <code class="break-all">{{ member.name }}</code>
            <span class="muted small"> · {{ member.size ?? '?' }} Б</span>
          </li>
        </ul>
      </details>

      <ReportCard :report="job.report" />
    </template>
  </section>
</template>
