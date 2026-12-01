<script setup lang="ts">
import type { PendingAction } from '../api/types'

defineProps<{ action: PendingAction | null }>()
defineEmits<{ confirm: [id: string]; cancel: [id: string] }>()
</script>

<template>
  <article v-if="action" class="consent-card"></article>
</template>
