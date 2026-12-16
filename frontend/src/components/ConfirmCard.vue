<script setup lang="ts">
import { computed, ref, watch } from 'vue'

// The one card for every action with a side effect: a link sent to an external service, an
// active scan, a posture check. `attestation` adds a checkbox that gates the confirm button.
const props = withDefaults(
  defineProps<{
    title: string
    explanation: string
    eyebrow?: string
    icon?: string
    target?: string
    attestation?: string
    confirmLabel?: string
    cancelLabel?: string
    busy?: boolean
    meta?: { label: string; value: string }[]
    note?: string
  }>(),
  {
    eyebrow: 'Потрібна ваша згода',
    icon: '!',
    target: '',
    attestation: '',
    confirmLabel: 'Підтвердити',
    cancelLabel: 'Скасувати',
    busy: false,
    meta: () => [],
    note: '',
  },
)
const emit = defineEmits<{ confirm: []; cancel: [] }>()

const attested = ref(false)
watch(
  () => props.target,
  () => {
    attested.value = false
  },
)

const canConfirm = computed(() => !props.busy && (!props.attestation || attested.value))
</script>

<template>
  <article class="consent-card">
    <header class="consent-head">
      <span class="consent-icon" aria-hidden="true">{{ icon }}</span>
      <div>
        <p class="eyebrow">{{ eyebrow }}</p>
        <h3>{{ title }}</h3>
      </div>
    </header>

    <p v-if="target" class="consent-target">{{ target }}</p>
    <p class="consent-explanation">{{ explanation }}</p>

    <dl v-if="meta.length" class="consent-meta">
      <div v-for="item in meta" :key="item.label">
        <dt>{{ item.label }}</dt>
        <dd>{{ item.value }}</dd>
      </div>
    </dl>

    <label v-if="attestation" class="consent-attestation">
      <input v-model="attested" type="checkbox" :disabled="busy" />
      <span>{{ attestation }}</span>
    </label>

    <div class="button-row">
      <button class="primary-button" type="button" :disabled="!canConfirm" @click="emit('confirm')">
        {{ confirmLabel }}
      </button>
      <button class="secondary-button" type="button" :disabled="busy" @click="emit('cancel')">
        {{ cancelLabel }}
      </button>
    </div>
    <p v-if="note" class="muted small">{{ note }}</p>
  </article>
</template>

<style scoped>
.consent-attestation {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  margin: 10px 0 12px;
  font-size: 0.9rem;
}

.consent-attestation input {
  margin-top: 3px;
}
</style>
