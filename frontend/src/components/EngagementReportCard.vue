<script setup lang="ts">
import { computed } from 'vue'

import type { EngagementReport } from '../api/types'
import RiskBadge from './RiskBadge.vue'

const props = defineProps<{ report: EngagementReport; target?: string }>()

const counts = computed(() => {
  const result = { high: 0, medium: 0, low: 0, info: 0 }
  for (const finding of props.report.findings) result[finding.severity] += 1
  return result
})
</script>

<template>
  <article class="report-card engagement-report">
    <header class="report-head">
      <div>
        <p class="eyebrow">Оцінка сайту · {{ props.report.mode }}</p>
        <h2 class="break-all">{{ props.target || props.report.target }}</h2>
      </div>
      <RiskBadge :level="props.report.risk_level" />
    </header>

    <p class="report-summary">
      {{ props.report.final_url }} · HTTP {{ props.report.base_status }} ·
      {{ props.report.requests_used }}/{{ props.report.requests_limit }} запитів
    </p>

    <div class="engagement-counts">
      <span class="source-tag sev-high">high {{ counts.high }}</span>
      <span class="source-tag sev-medium">medium {{ counts.medium }}</span>
      <span class="source-tag sev-low">low {{ counts.low }}</span>
    </div>

    <section v-if="props.report.findings.length" class="report-section">
      <h3>Що знайдено</h3>
      <div class="engagement-findings">
        <article
          v-for="finding in props.report.findings"
          :key="finding.id"
          class="engagement-finding"
          :class="`finding-${finding.severity}`"
        >
          <div class="engagement-finding-head">
            <strong>{{ finding.title }}</strong>
            <span class="muted small">{{ finding.severity }}</span>
          </div>
          <p class="muted small">{{ finding.details }}</p>
          <p class="engagement-fix"><strong>Що зробити:</strong> {{ finding.fix }}</p>
        </article>
      </div>
    </section>
    <p v-else class="report-empty">Проблем у межах огляду не виявлено.</p>

    <details v-if="props.report.probes.length" class="report-details">
      <summary>Додаткові перевірки ({{ props.report.probes.length }})</summary>
      <ul class="engagement-probes">
        <li v-for="probe in props.report.probes" :key="probe.path">
          <code>{{ probe.path }}</code> → {{ probe.status ?? 'помилка' }}
          <template v-if="probe.note"> — {{ probe.note }}</template>
        </li>
      </ul>
    </details>

    <p class="muted small break-all engagement-ledger">
      Ledger: {{ props.report.ledger_records }} записів · head
      <code>{{ props.report.ledger_head }}</code>
    </p>

    <details class="report-details">
      <summary>Межі перевірки</summary>
      <p class="muted">{{ props.report.limitations }}</p>
    </details>
  </article>
</template>

<style scoped>
.engagement-counts {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 10px 0;
}

.sev-high {
  color: #b42318;
  border-color: #b42318;
}

.sev-medium {
  color: #b54708;
  border-color: #b54708;
}

.sev-low {
  color: #175cd3;
  border-color: #175cd3;
}

.engagement-findings {
  display: grid;
  gap: 8px;
  margin-top: 8px;
}

.engagement-finding {
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-left-width: 4px;
  border-radius: var(--radius);
}

.finding-high {
  border-left-color: #b42318;
}

.finding-medium {
  border-left-color: #b54708;
}

.finding-low {
  border-left-color: #175cd3;
}

.finding-info {
  border-left-color: var(--line-strong);
}

.engagement-finding-head {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  align-items: baseline;
}

.engagement-finding p {
  margin: 4px 0 0;
}

.engagement-fix {
  font-size: 0.9rem;
}

.engagement-probes {
  margin: 8px 0 0;
  padding-left: 18px;
}

.engagement-ledger {
  margin-top: 12px;
}
</style>
