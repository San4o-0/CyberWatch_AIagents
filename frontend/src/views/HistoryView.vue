<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { api, errorMessage } from '../api/client'
import type { CheckDetail, CheckSummary } from '../api/types'
import ReportCard from '../components/ReportCard.vue'
import RiskBadge from '../components/RiskBadge.vue'

const checks = ref<CheckSummary[]>([])
const loading = ref(true)
const error = ref('')
const selected = ref<CheckDetail | null>(null)
const detailLoading = ref(false)
const deletingId = ref<string | null>(null)

const kindLabels: Record<CheckSummary['kind'], string> = {
  url: 'Посилання',
  domain: 'Домен',
  email: 'Пошта',
  message: 'Повідомлення',
}

function formatDate(value: string): string {
  try {
    return new Date(value).toLocaleString('uk-UA', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    })
  } catch {
    return value
  }
}

async function load(): Promise<void> {
  loading.value = true
  error.value = ''
  try {
    checks.value = await api.listChecks()
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function open(check: CheckSummary): Promise<void> {
  detailLoading.value = true
  error.value = ''
  try {
    selected.value = await api.getCheck(check.id)
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    detailLoading.value = false
  }
}

async function remove(check: CheckSummary): Promise<void> {
  if (!window.confirm(`Видалити перевірку «${check.target_display}»?`)) return
  deletingId.value = check.id
  error.value = ''
  try {
    await api.deleteCheck(check.id)
    checks.value = checks.value.filter((item) => item.id !== check.id)
    if (selected.value?.id === check.id) selected.value = null
  } catch (caught) {
    error.value = errorMessage(caught)
  } finally {
    deletingId.value = null
  }
}

onMounted(load)
</script>

<template>
  <section>
    <header class="page-head">
      <div>
        <p class="eyebrow">Особистий журнал</p>
        <h1>Мої перевірки</h1>
        <p class="muted">Тут зберігаються лише ваші перевірки. Повний звіт можна відкрити або видалити.</p>
      </div>
      <button class="secondary-button" type="button" :disabled="loading" @click="load">
        Оновити
      </button>
    </header>

    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="loading" class="muted">Завантажую історію…</p>

    <div v-else-if="checks.length === 0" class="empty-state">
      <span class="empty-icon" aria-hidden="true">◎</span>
      <h2>Поки що порожньо</h2>
      <p class="muted">Перейдіть у чат і перевірте перше посилання, домен, пошту або повідомлення.</p>
      <RouterLink class="primary-button" to="/">Перейти в чат</RouterLink>
    </div>

    <ul v-else class="history-list">
      <li v-for="check in checks" :key="check.id" class="history-item">
        <button class="history-main" type="button" @click="open(check)">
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
            @click="remove(check)"
          >
            ×
          </button>
        </div>
      </li>
    </ul>

    <div v-if="selected || detailLoading" class="modal-backdrop" @click.self="selected = null">
      <div class="modal" role="dialog" aria-modal="true" aria-label="Повний звіт">
        <button class="modal-close" type="button" aria-label="Закрити" @click="selected = null">×</button>
        <p v-if="detailLoading" class="muted">Завантажую звіт…</p>
        <template v-else-if="selected">
          <p class="eyebrow">{{ kindLabels[selected.kind] }} · {{ formatDate(selected.created_at) }}</p>
          <h2 class="break-all">{{ selected.target_display }}</h2>
          <ReportCard :report="selected.report" />
        </template>
      </div>
    </div>
  </section>
</template>
