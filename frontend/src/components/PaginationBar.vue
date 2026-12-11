<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    page: number
    totalPages: number
    total: number
    pageSize: number
    pageSizes?: number[]
    itemLabel?: string
  }>(),
  {
    pageSizes: () => [10, 25, 50],
    itemLabel: 'записів',
  },
)

const emit = defineEmits<{
  'update:page': [value: number]
  'update:pageSize': [value: number]
}>()

const from = computed(() => (props.total === 0 ? 0 : (props.page - 1) * props.pageSize + 1))
const to = computed(() => Math.min(props.total, props.page * props.pageSize))

const pages = computed<(number | 'gap')[]>(() => {
  const total = props.totalPages
  if (total <= 1) return []
  if (total <= 7) return Array.from({ length: total }, (_, index) => index + 1)

  const current = props.page
  const selected = new Set<number>([1, total, current - 1, current, current + 1])
  if (current <= 4) {
    ;[2, 3, 4, 5].forEach((value) => selected.add(value))
  }
  if (current >= total - 3) {
    ;[total - 4, total - 3, total - 2, total - 1].forEach((value) => selected.add(value))
  }

  const ordered = [...selected].filter((value) => value >= 1 && value <= total).sort((a, b) => a - b)
  const result: (number | 'gap')[] = []
  ordered.forEach((value, index) => {
    const previous = ordered[index - 1]
    if (previous !== undefined && value - previous > 1) result.push('gap')
    result.push(value)
  })
  return result
})

function go(value: number): void {
  if (value < 1 || value > props.totalPages || value === props.page) return
  emit('update:page', value)
}

function goItem(value: number | 'gap'): void {
  if (value === 'gap') return
  go(value)
}

function changeSize(event: Event): void {
  const value = Number((event.target as HTMLSelectElement).value)
  if (!Number.isFinite(value) || value <= 0) return
  emit('update:pageSize', value)
}
</script>

<template>
  <div v-if="total > 0" class="pagination-bar">
    <span class="pagination-info">
      Показано {{ from }}–{{ to }} із {{ total }} {{ itemLabel }}
    </span>

    <nav v-if="totalPages > 1" class="pagination-pages" aria-label="Сторінки">
      <button
        class="pagination-button"
        type="button"
        :disabled="page <= 1"
        aria-label="Попередня сторінка"
        @click="go(page - 1)"
      >
        ←
      </button>
      <template v-for="(item, index) in pages" :key="`${item}-${index}`">
        <span v-if="item === 'gap'" class="pagination-gap">…</span>
        <button
          v-else
          class="pagination-button"
          :class="{ 'pagination-button-active': item === page }"
          type="button"
          :aria-current="item === page ? 'page' : undefined"
          @click="goItem(item)"
        >
          {{ item }}
        </button>
      </template>
      <button
        class="pagination-button"
        type="button"
        :disabled="page >= totalPages"
        aria-label="Наступна сторінка"
        @click="go(page + 1)"
      >
        →
      </button>
    </nav>

    <label class="pagination-size">
      <span>На сторінці</span>
      <select :value="pageSize" @change="changeSize">
        <option v-for="size in pageSizes" :key="size" :value="size">{{ size }}</option>
      </select>
    </label>
  </div>
</template>
