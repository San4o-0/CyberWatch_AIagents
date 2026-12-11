<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import { api, errorMessage } from '../api/client'
import { auth } from '../auth'
import type { LabReport, Report, RunStatus } from '../api/types'
import BreachCard from '../components/BreachCard.vue'
import FileDeepCheck from '../components/FileDeepCheck.vue'
import LabReportCard from '../components/LabReportCard.vue'
import ReportCard from '../components/ReportCard.vue'
import UsernameCard from '../components/UsernameCard.vue'
import { fingerprintFile } from '../fileFingerprint'

type Tab = 'vuln' | 'email' | 'file' | 'username'

const activeTab = ref<Tab>('vuln')

const enabled = ref(false)
const zapAvailable = ref(false)
const zapVersion = ref<string | null>(null)
const zapChecking = ref(false)
const targets = ref<string[]>([])
const target = ref('http://juice-shop:3000')
const loading = ref(false)
const error = ref('')
const report = ref<LabReport | null>(null)
const warnings = ref<string[]>([])
const status = ref<RunStatus | ''>('')
const lastScanAt = ref('')
const scanConfirmed = ref(false)
const userRole = computed(() => auth.state.user?.role)

const email = ref('')
const emailLoading = ref(false)
const emailError = ref('')
const emailWarnings = ref<string[]>([])
const emailReport = ref<Report | null>(null)
const emailTarget = ref('')
const emailStatus = ref<RunStatus | ''>('')
const lastEmailAt = ref('')

const username = ref('')
const usernameLoading = ref(false)
const usernameError = ref('')
const usernameWarnings = ref<string[]>([])
const usernameReport = ref<Report | null>(null)
const usernameTarget = ref('')
const usernameStatus = ref<RunStatus | ''>('')
const lastUsernameAt = ref('')

const selectedFile = ref<File | null>(null)
const fileStage = ref<'' | 'hashing' | 'checking'>('')
const fileError = ref('')
const fileWarnings = ref<string[]>([])
const fileReport = ref<Report | null>(null)
const fileSha = ref('')
const dragOver = ref(false)

const statusText = computed(() => {
  if (loading.value) return 'ZAP виконує spider та active scan. Це може зайняти до 90 секунд.'
  if (status.value === 'partial') return 'Скан завершився частково: частина перевірок не встигла.'
  if (status.value === 'completed') return 'Скан завершено. Результат збережено в історії.'
  if (status.value === 'failed') return 'Скан не завершився. Перевірте, чи ZAP запущений.'
  return ''
})

const emailStatusText = computed(() => {
  if (emailLoading.value) return 'Перевіряю пошту у базі відомих витоків…'
  if (emailStatus.value === 'partial') return 'Частина джерел недоступна; результат може бути неповним.'
  if (emailStatus.value === 'completed') return 'Перевірку завершено. Результат збережено в історії.'
  return ''
})

const usernameStatusText = computed(() => {
  if (usernameLoading.value) return 'Maigret перевіряє публічні сайти. Це може зайняти до 15 секунд.'
  if (usernameStatus.value === 'partial') return 'Частина сайтів не відповіла; результат може бути неповним.'
  if (usernameStatus.value === 'completed') return 'Перевірку завершено. Результат збережено в історії.'
  return ''
})

async function loadStatus(): Promise<void> {
  zapChecking.value = true
  error.value = ''
  try {
    const response = await api.labStatus()
    enabled.value = response.enabled
    zapAvailable.value = response.zap_available
    zapVersion.value = response.zap_version
    targets.value = response.targets
    if (response.targets[0] && !target.value) target.value = response.targets[0]
  } catch (caught) {
    error.value = errorMessage(caught)
    zapAvailable.value = false
    zapVersion.value = null
  } finally {
    zapChecking.value = false
  }
}

async function runScan(): Promise<void> {
  if (!zapAvailable.value || !target.value.trim() || !scanConfirmed.value || loading.value) return
  loading.value = true
  error.value = ''
  warnings.value = []
  status.value = ''
  report.value = null
  lastScanAt.value = ''
  try {
    const response = await api.labScan(target.value.trim(), scanConfirmed.value)
    if (response.report) report.value = response.report
    warnings.value = response.warnings
    status.value = response.status
    lastScanAt.value = new Date().toISOString()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function runUsernameCheck(): Promise<void> {
  const value = username.value.trim().replace(/^@/, '')
  if (!value || usernameLoading.value) return
  usernameLoading.value = true
  usernameError.value = ''
  usernameWarnings.value = []
  usernameReport.value = null
  usernameStatus.value = ''
  try {
    const response = await api.checkUsername(value)
    usernameReport.value = response.report
    usernameTarget.value = response.target_display
    usernameWarnings.value = response.warnings
    usernameStatus.value = response.status
    lastUsernameAt.value = new Date().toISOString()
  } catch (caught) {
    usernameError.value = errorMessage(caught)
  } finally {
    usernameLoading.value = false
  }
}

async function runEmailCheck(): Promise<void> {
  const value = email.value.trim()
  if (!value || emailLoading.value) return
  emailLoading.value = true
  emailError.value = ''
  emailWarnings.value = []
  emailReport.value = null
  emailStatus.value = ''
  try {
    const response = await api.checkEmail(value)
    emailReport.value = response.report
    emailTarget.value = response.target_display
    emailWarnings.value = response.warnings
    emailStatus.value = response.status
    lastEmailAt.value = new Date().toISOString()
  } catch (caught) {
    emailError.value = errorMessage(caught)
  } finally {
    emailLoading.value = false
  }
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} Б`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`
  return `${(bytes / 1024 / 1024).toFixed(1)} МБ`
}

async function runFileCheck(file: File): Promise<void> {
  fileStage.value = 'hashing'
  try {
    const { sha256, magic } = await fingerprintFile(file)
    fileSha.value = sha256
    fileStage.value = 'checking'
    const response = await api.checkFile({ sha256, file_name: file.name, size: file.size, magic })
    fileReport.value = response.report
    fileWarnings.value = response.warnings
  } catch (caught) {
    fileError.value = errorMessage(caught)
  } finally {
    fileStage.value = ''
  }
}

function selectFile(file: File | null): void {
  if (!file || fileStage.value) return
  selectedFile.value = file
  fileReport.value = null
  fileError.value = ''
  fileWarnings.value = []
  fileSha.value = ''
  void runFileCheck(file)
}

function pickFile(event: Event): void {
  const input = event.target as HTMLInputElement
  selectFile(input.files?.[0] ?? null)
  input.value = ''
}

function dropFile(event: DragEvent): void {
  dragOver.value = false
  selectFile(event.dataTransfer?.files?.[0] ?? null)
}

function formatDate(value: string): string {
  if (!value) return ''
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? ''
    : date.toLocaleString('uk-UA', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
  })
}

onMounted(loadStatus)
</script>

<template>
  <section>
    <header class="page-head">
      <div>
        <p class="eyebrow">Вразливості, витоки пошти, файли та нікнейми</p>
        <h1>Сканер</h1>
        <p class="muted">
          Одна сторінка для активного ZAP-скану сайту, перевірки пошти у відомих витоках,
          перевірки файлів і пошуку публічних акаунтів за нікнеймом. Результати
          зберігаються в історії.
        </p>
      </div>
      <span class="soft-badge">Перевірка безпеки</span>
    </header>

    <div class="history-tabs">
      <button
        class="history-tab"
        :class="{ active: activeTab === 'vuln' }"
        type="button"
        @click="activeTab = 'vuln'"
      >
        Вразливості сайту
      </button>
      <button
        class="history-tab"
        :class="{ active: activeTab === 'email' }"
        type="button"
        @click="activeTab = 'email'"
      >
        Витоки пошти
      </button>
      <button
        class="history-tab"
        :class="{ active: activeTab === 'file' }"
        type="button"
        @click="activeTab = 'file'"
      >
        Файли
      </button>
      <button
        class="history-tab"
        :class="{ active: activeTab === 'username' }"
        type="button"
        @click="activeTab = 'username'"
      >
        Нікнейм
      </button>
    </div>

    <template v-if="activeTab === 'vuln'">
      <div class="lab-warning">
        Активні перевірки (SQL injection, XSS тощо) виконує ZAP. Сканування чужих
        сайтів без письмового дозволу може бути незаконним. Відповідальність за вибір
        цілі лежить на користувачі.
      </div>

      <div v-if="!enabled" class="empty-state">
        <h2>Lab-режим вимкнений</h2>
        <p class="muted">
          Увімкніть у `.env`:
          <code>LAB_MODE=true</code>, <code>ZAP_API_URL=http://zap:8080</code>,
          <code>ZAP_API_KEY=cyberwatch-lab</code>. Потім запустіть:
          <code>docker compose --profile lab up -d juice-shop zap</code>.
        </p>
      </div>

      <template v-else>
        <div class="lab-status-card">
          <div class="lab-status-main">
            <span
              class="status-dot"
              :class="zapAvailable ? 'status-dot-ok' : 'status-dot-bad'"
              aria-hidden="true"
            ></span>
            <div>
              <strong>{{ zapAvailable ? 'ZAP активний' : 'ZAP недоступний' }}</strong>
              <p v-if="zapAvailable" class="muted small">
                Версія {{ zapVersion || 'невідома' }} · Allowlist вимкнено — можна вказати
                будь-який http/https URL.
              </p>
              <p v-else class="muted small">
                {{
                  zapChecking
                    ? 'Перевіряю з’єднання з ZAP…'
                    : 'ZAP не відповідає. Запустіть контейнер zap і оновіть стан.'
                }}
              </p>
            </div>
          </div>
          <div class="lab-status-side">
            <button
              class="secondary-button"
              type="button"
              :disabled="zapChecking || loading"
              @click="loadStatus"
            >
              {{ zapChecking ? 'Перевіряю…' : 'Оновити стан ZAP' }}
            </button>
            <div v-if="targets.length" class="lab-targets">
              <span class="muted small">Типові цілі (не обмеження):</span>
              <code v-for="item in targets" :key="item">{{ item }}</code>
            </div>
          </div>
        </div>

        <form class="audit-form lab-form" @submit.prevent="runScan">
          <label class="sr-only" for="lab-target">Lab target</label>
          <input
            id="lab-target"
            v-model="target"
            type="text"
            :disabled="loading || !zapAvailable"
            placeholder="http://juice-shop:3000"
          />
          <button
            class="primary-button"
            type="submit"
            :disabled="loading || !zapAvailable || !target.trim() || !scanConfirmed"
          >
            {{
              loading
                ? 'ZAP сканує…'
                : zapAvailable
                  ? 'Запустити скан вразливостей'
                  : 'ZAP недоступний'
            }}
          </button>
        </form>

        <label class="check-option">
          <input v-model="scanConfirmed" type="checkbox" :disabled="loading" />
          <span>
            <strong>Я маю дозвіл власника системи на активне сканування.</strong> ZAP надсилатиме
            атакувальні запити (SQLi, XSS тощо). Сканувати чужі сайти без дозволу незаконно.
          </span>
        </label>
        <p v-if="userRole && userRole !== 'lab_operator'" class="muted small">
          Ваш акаунт має роль «користувач». Активний скан дозволено лише ролі «оператор
          лабораторії» — сервер відхилить запит і нічого не збереже.
        </p>

        <div v-if="lastScanAt" class="lab-last-scan">
          <span class="muted small">Скан виконано: {{ formatDate(lastScanAt) }}</span>
          <span class="source-tag">збережено в історії</span>
        </div>

        <p
          v-if="statusText"
          class="status-banner"
          :class="status === 'completed' ? 'status-ok' : 'status-warn'"
        >
          {{ statusText }}
        </p>

        <div v-if="warnings.length" class="warning-box">
          <strong>Попередження скану</strong>
          <ul class="warning-list">
            <li v-for="(warning, index) in warnings" :key="index">{{ warning }}</li>
          </ul>
        </div>

        <p v-if="error" class="error" role="alert">{{ error }}</p>

        <p v-if="loading" class="muted">
          ZAP виконує spider та active scan. Не закривайте сторінку.
        </p>

        <LabReportCard v-if="report" :report="report" :target="target" />

        <div v-else-if="!loading" class="empty-state compact-empty">
          <h2>Ще немає результатів</h2>
          <p class="muted">Запустіть перший скан — результат з’явиться тут і в історії.</p>
        </div>
      </template>
    </template>

    <template v-else-if="activeTab === 'email'">
      <div class="lab-warning">
        Перевірка йде через HIBP або безкоштовний XposedOrNot. Повна адреса не
        зберігається: у звіті й історії показується маска. Увімкніть перевірку лише
        за згодою власника пошти.
      </div>

      <form class="audit-form lab-form" @submit.prevent="runEmailCheck">
        <label class="sr-only" for="breach-email">Email</label>
        <input
          id="breach-email"
          v-model="email"
          type="email"
          autocomplete="email"
          :disabled="emailLoading"
          placeholder="you@example.com"
        />
        <button class="primary-button" type="submit" :disabled="emailLoading || !email.trim()">
          {{ emailLoading ? 'Перевіряю…' : 'Перевірити витоки' }}
        </button>
      </form>

      <div v-if="lastEmailAt" class="lab-last-scan">
        <span class="muted small">Остання перевірка: {{ formatDate(lastEmailAt) }}</span>
        <span class="source-tag">збережено в історії</span>
      </div>

      <p
        v-if="emailStatusText"
        class="status-banner"
        :class="emailStatus === 'completed' ? 'status-ok' : 'status-warn'"
      >
        {{ emailStatusText }}
      </p>

      <div v-if="emailWarnings.length" class="warning-box">
        <strong>Що було недоступно</strong>
        <ul class="warning-list">
          <li v-for="(warning, index) in emailWarnings" :key="index">{{ warning }}</li>
        </ul>
      </div>

      <p v-if="emailError" class="error" role="alert">{{ emailError }}</p>

      <BreachCard v-if="emailReport" :report="emailReport" :target="emailTarget" />

      <div v-else-if="!emailLoading" class="empty-state compact-empty">
        <h2>Введіть пошту</h2>
        <p class="muted">
          Сканер покаже сервіси, дати витоків і типи даних, які там були. Якщо витоків
          не знайдено — це не гарантує повної безпеки.
        </p>
      </div>
    </template>

    <template v-else-if="activeTab === 'file'">
      <div class="lab-warning">
        Файл не залишає ваш комп'ютер: браузер рахує його SHA-256 і читає перші байти, щоб
        визначити справжній тип. У VirusTotal надсилається лише хеш — якщо файл там уже
        перевіряли, ви побачите результат антивірусів.
      </div>

      <label
        class="file-drop"
        :class="{ active: dragOver, busy: fileStage !== '' }"
        @dragover.prevent="dragOver = true"
        @dragleave.prevent="dragOver = false"
        @drop.prevent="dropFile"
      >
        <input class="sr-only" type="file" :disabled="fileStage !== ''" @change="pickFile" />
        <strong class="break-all">
          {{ selectedFile ? selectedFile.name : 'Перетягніть файл сюди або натисніть, щоб вибрати' }}
        </strong>
        <span class="muted small">
          {{
            selectedFile
              ? formatSize(selectedFile.size)
              : 'Програми (.exe, .msi), скрипти, документи, архіви — до 512 МБ'
          }}
        </span>
      </label>

      <p v-if="fileStage" class="status-banner status-warn">
        {{ fileStage === 'hashing' ? 'Рахую SHA-256 у браузері…' : 'Перевіряю хеш у VirusTotal…' }}
      </p>

      <p v-if="fileSha" class="muted small break-all">
        SHA-256: <code>{{ fileSha }}</code> ·
        <a
          :href="`https://www.virustotal.com/gui/file/${fileSha}`"
          target="_blank"
          rel="noopener noreferrer"
          >відкрити у VirusTotal</a
        >
      </p>

      <div v-if="fileWarnings.length" class="warning-box">
        <strong>Що було недоступно</strong>
        <ul class="warning-list">
          <li v-for="(warning, index) in fileWarnings" :key="index">{{ warning }}</li>
        </ul>
      </div>

      <p v-if="fileError" class="error" role="alert">{{ fileError }}</p>

      <ReportCard v-if="fileReport" :report="fileReport" />

      <FileDeepCheck v-if="selectedFile && !fileStage" :file="selectedFile" />

      <div v-else-if="!fileStage" class="empty-state compact-empty">
        <h2>Виберіть файл</h2>
        <p class="muted">
          Перевіримо, чи не замаскована програма під документ чи фото, чи не відомий файл
          антивірусам і чи безпечно його відкривати.
        </p>
      </div>
    </template>

    <template v-else>
      <div class="lab-warning">
        Maigret надсилає нікнейм на багато публічних сайтів. Використовуйте перевірку
        лише для власного нікнейма або з дозволу людини. Знайдений профіль не доводить,
        що він належить конкретній особі.
      </div>

      <form class="audit-form lab-form" @submit.prevent="runUsernameCheck">
        <label class="sr-only" for="username-check">Нікнейм</label>
        <input
          id="username-check"
          v-model="username"
          type="text"
          autocomplete="username"
          :disabled="usernameLoading"
          placeholder="soxoj або @soxoj"
        />
        <button
          class="primary-button"
          type="submit"
          :disabled="usernameLoading || !username.trim()"
        >
          {{ usernameLoading ? 'Шукаю акаунти…' : 'Перевірити нікнейм' }}
        </button>
      </form>

      <div v-if="lastUsernameAt" class="lab-last-scan">
        <span class="muted small">Остання перевірка: {{ formatDate(lastUsernameAt) }}</span>
        <span class="source-tag">збережено в історії</span>
      </div>

      <p
        v-if="usernameStatusText"
        class="status-banner"
        :class="usernameStatus === 'completed' ? 'status-ok' : 'status-warn'"
      >
        {{ usernameStatusText }}
      </p>

      <div v-if="usernameWarnings.length" class="warning-box">
        <strong>Що було недоступно</strong>
        <ul class="warning-list">
          <li v-for="(warning, index) in usernameWarnings" :key="index">{{ warning }}</li>
        </ul>
      </div>

      <p v-if="usernameError" class="error" role="alert">{{ usernameError }}</p>

      <UsernameCard v-if="usernameReport" :report="usernameReport" :target="usernameTarget" />

      <div v-else-if="!usernameLoading" class="empty-state compact-empty">
        <h2>Введіть нікнейм</h2>
        <p class="muted">
          Сканер покаже публічні профілі на популярних сайтах. Це допомагає оцінити
          цифровий слід, але не є доказом належності акаунтів.
        </p>
      </div>
    </template>
  </section>
</template>
