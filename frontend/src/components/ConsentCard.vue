<script setup lang="ts">
import { computed } from 'vue'

import type { PendingAction } from '../api/types'
import ConfirmCard from './ConfirmCard.vue'

const props = defineProps<{ action: PendingAction; busy?: boolean }>()
const emit = defineEmits<{ confirm: [id: string]; cancel: [id: string] }>()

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

const meta = computed(() => [
  { label: 'Сервіс', value: toolName.value },
  ...(expires.value ? [{ label: 'Дійсне до', value: expires.value }] : []),
])

const explanation = computed(() =>
  polling.value
    ? `${toolName.value} ще обробляє посилання. Ідентифікатор сканування збережено, тому дочитування не запускає нове сканування.`
    : props.action.explanation,
)

const confirmLabel = computed(() => {
  if (props.busy) return polling.value ? 'Дочитую…' : 'Виконую…'
  return polling.value ? 'Дочитати результат' : 'Підтвердити'
})
</script>

<template>
  <ConfirmCard
    :icon="polling ? '…' : '!'"
    :eyebrow="polling ? 'Сканування ще триває' : 'Потрібна ваша згода'"
    :title="polling ? 'Результат ще не готовий' : 'Відправити посилання на сканування?'"
    :target="action.target_display"
    :explanation="explanation"
    :meta="meta"
    :busy="busy"
    :confirm-label="confirmLabel"
    :cancel-label="polling ? 'Не чекати' : 'Скасувати'"
    :note="
      polling
        ? ''
        : 'Без підтвердження посилання не надсилається. Повторне підтвердження не створює друге сканування.'
    "
    @confirm="emit('confirm', action.id)"
    @cancel="emit('cancel', action.id)"
  />
</template>
