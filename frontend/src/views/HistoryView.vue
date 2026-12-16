<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { api, errorMessage } from '../api/client'
import type {
  AuditDetail,
  AuditSummary,
  CheckDetail,
  CheckSummary,
  EngagementDetail,
  EngagementSummary,
  LabDetail,
  LabSummary,
} from '../api/types'
import AuditReportCard from '../components/AuditReportCard.vue'
import BreachCard from '../components/BreachCard.vue'
import EngagementReportCard from '../components/EngagementReportCard.vue'
import LabReportCard from '../components/LabReportCard.vue'
import ReportCard from '../components/ReportCard.vue'
import RiskBadge from '../components/RiskBadge.vue'
import UsernameCard from '../components/UsernameCard.vue'
import { formatDate } from '../utils/format'

type Tab = 'checks' | 'engagements' | 'audits' | 'lab'

const activeTab = ref<Tab>('checks')
const checks = ref<CheckSummary[]>([])
const engagements = ref<EngagementSummary[]>([])
const audits = ref<AuditSummary[]>([])
const labScans = ref<LabSummary[]>([])
const loading = ref(true)
const detailLoading = ref(false)
const error = ref('')
const deletingId = ref<string | null>(null)

const selectedCheck = ref<CheckDetail | null>(null)
const selectedEngagement = ref<EngagementDetail | null>(null)
const selectedAudit = ref<AuditDetail | null>(null)
const selectedLab = ref<LabDetail | null>(null)

const kindLabels: Record<CheckSummary['kind'], string> = {
  url: 'Посилання',
  domain: 'Домен',
  email: 'Пошта',
  message: 'Повідомлення',
  file: 'Файл',
  username: 'Нікнейм',
}

const counts = computed(() => ({
  checks: checks.value.length,
  engagements: engagements.value.length,
  audits: audits.value.length,
  lab: labScans.value.length,
}))

// Kept out of the template: a `//` inside a template expression breaks vue-tsc's generated
// code for the rest of the file.
const auditInChat = { path: '/chat', query: { prompt: 'Зроби аудит сайту https://' } }

function clearSelection(): void {
  selectedCheck.value = null
  selectedEngagement.value = null
  selectedAudit.value = null
  selectedLab.value = null
}

function handleEscape(event: KeyboardEvent): void {
  if (event.key === 'Escape') clearSelection()
}

async function load(): Promise<void> {
  loading.value = true
  error.value = ''
  try {
    checks.value = await api.listChecks()
    audits.value = await api.listAudits()
    try {
      engagements.value = await api.listEngagementRuns()
    } catch {
      engagements.value = []
    }
    try {
      labScans.value = await api.listLabScans()
    } catch {
      labScans.value = []
    }
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function openCheck(check: CheckSummary): Promise<void> {
  detailLoading.value = true
  error.value = ''
  clearSelection()
  try {
    selectedCheck.value = await api.getCheck(check.id)
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    detailLoading.value = false
  }
}

async function openEngagement(item: EngagementSummary): Promise<void> {
  detailLoading.value = true
  error.value = ''
  clearSelection()
  try {
    selectedEngagement.value = await api.getEngagementRun(item.id)
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    detailLoading.value = false
  }
}

async function openAudit(audit: AuditSummary): Promise<void> {
  detailLoading.value = true
  error.value = ''
  clearSelection()
  try {
    selectedAudit.value = await api.getAudit(audit.id)
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    detailLoading.value = false
  }
}

async function openLab(scan: LabSummary): Promise<void> {
  detailLoading.value = true
  error.value = ''
  clearSelection()
  try {
    selectedLab.value = await api.getLabScan(scan.id)
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    detailLoading.value = false
  }
}

async function removeCheck(check: CheckSummary): Promise<void> {
  if (!window.confirm(`Видалити перевірку «${check.target_display}»?`)) return
  deletingId.value = check.id
  try {
    await api.deleteCheck(check.id)
    checks.value = checks.value.filter((item) => item.id !== check.id)
    if (selectedCheck.value?.id === check.id) clearSelection()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    deletingId.value = null
  }
}

async function removeEngagement(item: EngagementSummary): Promise<void> {
  if (!window.confirm(`Видалити оцінку «${item.target_display}»?`)) return
  deletingId.value = item.id
  try {
    await api.deleteEngagementRun(item.id)
    engagements.value = engagements.value.filter((row) => row.id !== item.id)
    if (selectedEngagement.value?.id === item.id) clearSelection()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    deletingId.value = null
  }
}

async function removeAudit(audit: AuditSummary): Promise<void> {
  if (!window.confirm(`Видалити аудит «${audit.target_display}»?`)) return
  deletingId.value = audit.id
  try {
    await api.deleteAudit(audit.id)
    audits.value = audits.value.filter((item) => item.id !== audit.id)
    if (selectedAudit.value?.id === audit.id) clearSelection()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    deletingId.value = null
  }
}

async function removeLab(scan: LabSummary): Promise<void> {
  if (!window.confirm(`Видалити lab-скан «${scan.target_display}»?`)) return
  deletingId.value = scan.id
  try {
    await api.deleteLabScan(scan.id)
    labScans.value = labScans.value.filter((item) => item.id !== scan.id)
    if (selectedLab.value?.id === scan.id) clearSelection()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    deletingId.value = null
  }
}

onMounted(() => {
  void load()
  window.addEventListener('keydown', handleEscape)
})

onUnmounted(() => {
  window.removeEventListener('keydown', handleEscape)
})
</script>

<template>
  <section>
    <header class="page-head">
      <div>
        <p class="eyebrow">Особистий журнал</p>
        <h1>Мої перевірки</h1>
        <p class="muted">
          Тут зберігаються лише ваші дані: перевірки з чату, огляди й аудити сайтів і повні
          сканування.
        </p>
      </div>
      <button class="secondary-button" type="button" :disabled="loading" @click="load">
        Оновити
      </button>
    </header>

    <div class="history-tabs">
      <button
        class="history-tab"
        :class="{ active: activeTab === 'checks' }"
        type="button"
        @click="activeTab = 'checks'"
      >
        Перевірки <span>{{ counts.checks }}</span>
      </button>
      <button
        class="history-tab"
        :class="{ active: activeTab === 'engagements' }"
        type="button"
        @click="activeTab = 'engagements'"
      >
        Огляди сайту <span>{{ counts.engagements }}</span>
      </button>
      <button
        class="history-tab"
        :class="{ active: activeTab === 'audits' }"
        type="button"
        @click="activeTab = 'audits'"
      >
        Аудити сайту <span>{{ counts.audits }}</span>
      </button>
      <button
        class="history-tab"
        :class="{ active: activeTab === 'lab' }"
        type="button"
        @click="activeTab = 'lab'"
      >
        Повні сканування <span>{{ counts.lab }}</span>
      </button>
    </div>

    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="loading" class="muted">Завантажую історію…</p>

    <template v-else>
      <div v-if="activeTab === 'checks'">
        <div v-if="checks.length === 0" class="empty-state">
          <span class="empty-icon" aria-hidden="true">◎</span>
          <h2>Поки що порожньо</h2>
          <p class="muted">Перейдіть у чат і перевірте перше посилання, домен, пошту або повідомлення.</p>
          <RouterLink class="primary-button" to="/chat">Перейти в чат</RouterLink>
        </div>
        <ul v-else class="history-list">
          <li v-for="check in checks" :key="check.id" class="history-item">
            <button class="history-main" type="button" @click="openCheck(check)">
              <span class="history-kind">{{ kindLabels[check.kind] }}</span>
              <span class="history-target">{{ check.target_display }}</span>
              <span class="history-date">{{ formatDate(check.created_at) }}</span>
            </button>
            <div class="history-side">
              <RiskBadge :level="check.risk_level" compact />
              <button
                class="icon-button"
                type="button"
                :disabled="deletingId === check.id"
                aria-label="Видалити перевірку"
                @click="removeCheck(check)"
              >
                ×
              </button>
            </div>
          </li>
        </ul>
      </div>

      <div v-else-if="activeTab === 'engagements'">
        <div v-if="engagements.length === 0" class="empty-state">
          <span class="empty-icon" aria-hidden="true">◈</span>
          <h2>Оглядів ще немає</h2>
          <p class="muted">
            Запустіть швидку оцінку на сторінці «Для власників сайтів». Повні сканування
            зберігаються в сусідній вкладці.
          </p>
          <RouterLink class="primary-button" to="/engagement">Для власників сайтів</RouterLink>
        </div>
        <ul v-else class="history-list">
          <li v-for="item in engagements" :key="item.id" class="history-item">
            <button class="history-main" type="button" @click="openEngagement(item)">
              <span class="history-kind">Оцінка · {{ item.mode }}</span>
              <span class="history-target">{{ item.target_display }}</span>
              <span class="history-date">{{ formatDate(item.created_at) }}</span>
            </button>
            <div class="history-side">
              <RiskBadge :level="item.risk_level" compact />
              <button
                class="icon-button"
                type="button"
                :disabled="deletingId === item.id"
                aria-label="Видалити оцінку"
                @click="removeEngagement(item)"
              >
                ×
              </button>
            </div>
          </li>
        </ul>
      </div>

      <div v-else-if="activeTab === 'audits'">
        <div v-if="audits.length === 0" class="empty-state">
          <span class="empty-icon" aria-hidden="true">◇</span>
          <h2>Аудитів ще немає</h2>
          <p class="muted">Напишіть у чаті «Зроби аудит https://…» — звіт з'явиться тут.</p>
          <RouterLink class="primary-button" :to="auditInChat">Зробити аудит у чаті</RouterLink>
        </div>
        <ul v-else class="history-list">
          <li v-for="audit in audits" :key="audit.id" class="history-item">
            <button class="history-main" type="button" @click="openAudit(audit)">
              <span class="history-kind">Аудит</span>
              <span class="history-target">{{ audit.target_display }}</span>
              <span class="history-date">{{ formatDate(audit.created_at) }}</span>
            </button>
            <div class="history-side">
              <RiskBadge :level="audit.risk_level" compact />
              <button
                class="icon-button"
                type="button"
                :disabled="deletingId === audit.id"
                aria-label="Видалити аудит"
                @click="removeAudit(audit)"
              >
                ×
              </button>
            </div>
          </li>
        </ul>
      </div>

      <div v-else>
        <div v-if="labScans.length === 0" class="empty-state">
          <span class="empty-icon" aria-hidden="true">△</span>
          <h2>Повних сканувань ще немає</h2>
          <p class="muted">
            Напишіть у чаті «Запусти повне сканування https://…» або скористайтесь сторінкою
            «Для власників сайтів» — результат з’явиться тут.
          </p>
          <RouterLink class="primary-button" to="/engagement">Для власників сайтів</RouterLink>
        </div>
        <ul v-else class="history-list">
          <li v-for="scan in labScans" :key="scan.id" class="history-item">
            <button class="history-main" type="button" @click="openLab(scan)">
              <span class="history-kind">Скан</span>
              <span class="history-target">{{ scan.target_display }}</span>
              <span class="history-date">{{ formatDate(scan.created_at) }}</span>
            </button>
            <div class="history-side">
              <RiskBadge :level="scan.risk_level" compact />
              <button
                class="icon-button"
                type="button"
                :disabled="deletingId === scan.id"
                aria-label="Видалити lab-скан"
                @click="removeLab(scan)"
              >
                ×
              </button>
            </div>
          </li>
        </ul>
      </div>
    </template>

    <div
      v-if="selectedCheck || selectedEngagement || selectedAudit || selectedLab || detailLoading"
      class="modal-backdrop"
      @click.self="clearSelection"
    >
      <div class="modal" role="dialog" aria-modal="true" aria-label="Повний звіт">
        <button class="modal-close" type="button" aria-label="Закрити" @click="clearSelection">×</button>
        <p v-if="detailLoading" class="muted">Завантажую звіт…</p>
        <template v-else-if="selectedCheck">
          <p class="eyebrow">{{ kindLabels[selectedCheck.kind] }} · {{ formatDate(selectedCheck.created_at) }}</p>
          <h2 class="break-all">{{ selectedCheck.target_display }}</h2>
          <UsernameCard
            v-if="selectedCheck.kind === 'username'"
            :report="selectedCheck.report"
            :target="selectedCheck.target_display"
          />
          <BreachCard
            v-else-if="selectedCheck.kind === 'email'"
            :report="selectedCheck.report"
            :target="selectedCheck.target_display"
          />
          <ReportCard
            v-else
            :report="selectedCheck.report"
            :title="selectedCheck.kind === 'message' ? undefined : selectedCheck.target_display"
          />
        </template>
        <template v-else-if="selectedEngagement">
          <EngagementReportCard
            :report="selectedEngagement.report"
            :target="selectedEngagement.target_display"
          />
        </template>
        <template v-else-if="selectedAudit">
          <p class="eyebrow">Аудит · {{ formatDate(selectedAudit.created_at) }}</p>
          <AuditReportCard :report="selectedAudit.report" :target="selectedAudit.target_display" />
        </template>
        <template v-else-if="selectedLab">
          <p class="eyebrow">Повне сканування · {{ formatDate(selectedLab.created_at) }}</p>
          <LabReportCard :report="selectedLab.report" :target="selectedLab.target_display" />
        </template>
      </div>
    </div>
  </section>
</template>
