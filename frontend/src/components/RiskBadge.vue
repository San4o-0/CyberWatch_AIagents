<script setup lang="ts">
import { computed } from 'vue'

import type { RiskLevel } from '../api/types'

const props = defineProps<{ level: RiskLevel; compact?: boolean }>()

const labels: Record<RiskLevel, string> = {
  low: 'Низький ризик',
  medium: 'Середній ризик',
  high: 'Високий ризик',
  unknown: 'Невідомо',
}

const label = computed(() => labels[props.level] ?? props.level)
</script>

<template>
  <span class="risk-badge" :class="[`risk-${level}`, { compact }]">{{ label }}</span>
</template>
