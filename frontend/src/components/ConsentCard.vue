<script setup lang="ts">
import { computed } from 'vue'

import type { PendingAction } from '../api/types'

const props = defineProps<{ action: PendingAction; busy?: boolean }>()
defineEmits<{ confirm: [id: string]; cancel: [id: string] }>()

const toolName = computed(() =>
  props.action.tool === 'urlscan_submit' ? 'URLScan' : 'VirusTotal',
)

const polling = computed(() => props.action.state === 'polling')

const expires = computed(() => {
  if (polling.value || !props.action.expires_at) return ''
  try {
    return new Date(props.action.expires_at).toLocaleString('uk-UA', {
      day: '2-digit',
      month: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    })
  } catch {
    return ''
  }
})
</script>

<template>
  <article class="consent-card">
    <header class="consent-head">
      <span class="consent-icon" aria-hidden="true">{{ polling ? '…' : '!' }}</span>
      <div>
        <p class="eyebrow">{{ polling ? 'Сканування ще триває' : 'Потрібна ваша згода' }}</p>
        <h3>{{ polling ? 'Результат ще не готовий' : 'Відправити посилання на сканування?' }}</h3>
      </div>
    </header>

    <p class="consent-target">{{ action.target_display }}</p>
    <p v-if="polling" class="consent-explanation">
      {{ toolName }} ще обробляє посилання. Ідентифікатор сканування збережено, тому
      дочитування не запускає нове сканування.
    </p>
    <p v-else class="consent-explanation">{{ action.explanation }}</p>

    <dl class="consent-meta">
      <div>
        <dt>Сервіс</dt>
        <dd>{{ toolName }}</dd>
      </div>
      <div v-if="expires">
        <dt>Дійсне до</dt>
        <dd>{{ expires }}</dd>
      </div>
    </dl>

    <div class="button-row">
      <button
        class="primary-button"
        type="button"
        :disabled="busy"
        @click="$emit('confirm', action.id)"
      >
        <template v-if="busy">{{ polling ? 'Дочитую…' : 'Виконую…' }}</template>
        <template v-else>{{ polling ? 'Дочитати результат' : 'Підтвердити' }}</template>
      </button>
      <button
        class="secondary-button"
        type="button"
        :disabled="busy"
        @click="$emit('cancel', action.id)"
      >
        {{ polling ? 'Не чекати' : 'Скасувати' }}
      </button>
    </div>
    <p v-if="!polling" class="muted small">
      Без підтвердження посилання не надсилається. Повторне підтвердження не створює друге
      сканування.
    </p>
  </article>
</template>
