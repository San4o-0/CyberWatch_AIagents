<script setup lang="ts">
import { computed } from 'vue'

import type { PendingAction } from '../api/types'

const props = defineProps<{ action: PendingAction; busy?: boolean }>()
defineEmits<{ confirm: [id: string]; cancel: [id: string] }>()

const toolName = computed(() =>
  props.action.tool === 'urlscan_submit' ? 'URLScan' : 'VirusTotal',
)

const expires = computed(() => {
  if (!props.action.expires_at) return ''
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
      <span class="consent-icon" aria-hidden="true">!</span>
      <div>
        <p class="eyebrow">Потрібна ваша згода</p>
        <h3>Відправити посилання на сканування?</h3>
      </div>
    </header>

    <p class="consent-target">{{ action.target_display }}</p>
    <p class="consent-explanation">{{ action.explanation }}</p>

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
        {{ busy ? 'Виконую…' : 'Підтвердити' }}
      </button>
      <button
        class="secondary-button"
        type="button"
        :disabled="busy"
        @click="$emit('cancel', action.id)"
      >
        Скасувати
      </button>
    </div>
    <p class="muted small">
      Без підтвердження посилання не надсилається. Повторне підтвердження не створює друге
      сканування.
    </p>
  </article>
</template>
