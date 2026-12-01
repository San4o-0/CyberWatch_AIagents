<script setup lang="ts">
import type { Report } from '../api/types'

defineProps<{ report: Report | null }>()
</script>

<template>
  <article v-if="report" class="report-card"></article>
</template>
