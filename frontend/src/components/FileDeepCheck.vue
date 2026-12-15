<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'

import { api, errorMessage } from '../api/client'
import type { FileJob, FileOptions } from '../api/types'
import ReportCard from './ReportCard.vue'

// conversationId: the chat the file was dropped into, so the deep result stays there too.
const props = defineProps<{ file: File; conversationId?: string | null }>()

const POLL_MS = 10_000
const MAX_POLL_MS = 25 * 60 * 1000

const options = ref<FileOptions | null>(null)
const sendVirustotal = ref(false)
const job = ref<FileJob | null>(null)
const uploading = ref(false)
const error = ref('')
const resultEl = ref<HTMLElement | null>(null)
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
  failed: 'помилка',
  timeout: 'не встиг',
}

function stateText(state: string | null, requested: boolean): string {
  if (!requested) return 'не надсилався'
  return state ? (stateLabels[state] ?? state) : '—'
}

const scriptLabels: Record<string, string> = {
  batch: 'командний файл (.bat/.cmd)',
  powershell: 'скрипт PowerShell',
  shell: 'shell-скрипт',
  vbscript: 'скрипт VBScript',
  python: 'скрипт Python',
}

const indicatorLabels: Record<string, string> = {
  encoded_command: 'закодована команда',
  download: 'завантаження з інтернету',
  hidden_execution: 'прихований запуск',
  persistence: 'автозапуск',
  defense_evasion: 'вимкнення захисту',
  credential_access: 'доступ до паролів',
}

function scriptLabel(language: string | null): string {
  return (language && scriptLabels[language]) || 'скрипт'
}

function indicatorLabel(kind: string | null): string {
  return (kind && indicatorLabels[kind]) || kind || 'підозріла команда'
}

function antivirusText(status: string | null): string {
  if (status === 'clean') return 'загроз не знайдено'
  if (status === 'not_configured') return 'не налаштований'
  if (status === 'timeout') return 'не встиг завершити перевірку'
  return 'тимчасово недоступний'
}

async function revealResult(): Promise<void> {
  await nextTick()
  resultEl.value?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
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
  void revealResult()
  try {
    job.value = await api.analyzeFile(
      props.file,
      sendVirustotal.value,
      props.conversationId ?? undefined,
    )
    startedAt = Date.now()
    schedulePoll()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    uploading.value = false
    void revealResult()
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
    options.value = { max_upload_mb: 32, virustotal: false, analyzer: false }
  }
})

onUnmounted(stopPolling)
</script>

<template>
  <section class="deep-check">
    <h3>Глибока перевірка</h3>
    <p class="muted">
      Натисніть «Завантажити і перевірити», щоб запустити глибоку перевірку: файл завантажиться
      на сервер CyberWatch, його розпакують і розберуть без запуску в ізольованому контейнері
      без доступу в інтернет, а потім одразу видалять.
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

    <p v-if="tooLarge" class="error">Файл більший за {{ options?.max_upload_mb }} МБ.</p>
    <p v-if="options && !options.analyzer" class="error">Аналізатор файлів зараз недоступний.</p>

    <button class="primary-button" type="button" :disabled="!canStart" @click="start">
      {{ uploading ? 'Завантажую і розбираю…' : 'Завантажити і перевірити' }}
    </button>

    <div ref="resultEl" class="deep-result">
      <p v-if="uploading" class="status-banner status-warn" role="status">
        Завантажую файл на сервер і запускаю ізольований аналіз…
      </p>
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
          <div v-if="job.static.script">
            <dt>Скрипт</dt>
            <dd>
              {{ scriptLabel(job.static.script.language) }}, рядків: {{ job.static.script.lines }}
              <template v-if="job.static.script.truncated">
                (перевірено перші 1 МБ)
              </template>
              ·
              <template v-if="job.static.script.indicators.length">
                знайдено підозрілі команди: {{ job.static.script.indicators.length }}
              </template>
              <template v-else>підозрілих команд не знайдено</template>
            </dd>
          </div>
          <div v-if="job.static.kind === 'other' && !job.static.pe && !job.static.archive && !job.static.script">
            <dt>Тип</dt>
            <dd>статичний аналізатор не знайшов PE-програми, архіву або відомого скрипта</dd>
          </div>
          <div v-if="job.static.antivirus">
            <dt>Антивірус {{ job.static.antivirus.engine || 'ClamAV' }}</dt>
            <dd>
              <template v-if="job.static.antivirus.infected">
                <strong>знайдено загрозу:</strong>
                {{ job.static.antivirus.signatures.join(', ') || 'шкідливий файл' }}
              </template>
              <template v-else>
                {{ antivirusText(job.static.antivirus.status) }}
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
        </dl>

        <details v-if="job.static.script?.indicators.length" class="deep-members">
          <summary>Підозрілі команди у скрипті ({{ job.static.script.indicators.length }})</summary>
          <ul>
            <li v-for="(item, index) in job.static.script.indicators" :key="`${item.line}-${index}`">
              <strong>{{ indicatorLabel(item.kind) }}</strong>
              <span class="muted small"> · рядок {{ item.line }}</span>
              <code class="break-all"> {{ item.match }}</code>
            </li>
          </ul>
        </details>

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
    </div>
  </section>
</template>
