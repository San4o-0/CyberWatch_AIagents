<script setup lang="ts">
import { computed } from 'vue'

import type { ScanResult } from '../api/types'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ scan: ScanResult }>()

const level = computed(() => (props.scan.malicious ? 'high' : 'low'))
const title = computed(() =>
  props.scan.malicious ? 'URLScan позначив сторінку як шкідливу' : 'URLScan не знайшов шкідливого вердикту',
)
const domains = computed(() => (props.scan.domains ?? []).slice(0, 8))
const ips = computed(() => (props.scan.ips ?? []).slice(0, 8))
</script>

<template>
  <article class="scan-card">
    <header class="scan-head">
      <div>
        <p class="eyebrow">Результат URLScan</p>
        <h3>{{ title }}</h3>
      </div>
      <RiskBadge :level="level" compact />
    </header>

    <a
      v-if="scan.screenshot"
      class="scan-shot"
      :href="scan.result_url || scan.screenshot"
      target="_blank"
      rel="noopener noreferrer"
    >
      <img
        :src="scan.screenshot"
        alt="Скриншот сторінки з URLScan"
        loading="lazy"
        referrerpolicy="no-referrer"
      />
    </a>

    <dl class="scan-meta">
      <div v-if="scan.final_url">
        <dt>Кінцева адреса</dt>
        <dd class="break-all">{{ scan.final_url }}</dd>
      </div>
      <div v-if="scan.score !== undefined && scan.score !== null">
        <dt>Оцінка URLScan</dt>
        <dd>{{ scan.score }}</dd>
      </div>
      <div v-if="scan.redirected_to_other_domain">
        <dt>Перенаправлення</dt>
        <dd>На інший домен</dd>
      </div>
    </dl>

    <div v-if="domains.length || ips.length" class="scan-lists">
      <div v-if="domains.length">
        <strong>Домени</strong>
        <span v-for="domain in domains" :key="domain" class="source-tag">{{ domain }}</span>
      </div>
      <div v-if="ips.length">
        <strong>IP-адреси</strong>
        <span v-for="ip in ips" :key="ip" class="source-tag">{{ ip }}</span>
      </div>
    </div>

    <a
      v-if="scan.result_url"
      class="text-link"
      :href="scan.result_url"
      target="_blank"
      rel="noopener noreferrer"
    >
      Відкрити повний результат на URLScan
    </a>
  </article>
</template>
