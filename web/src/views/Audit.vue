<script setup lang="ts">
import { ref } from 'vue'
import { api, type AuditEntry } from '../api'
import { usePoll } from '../poll'
import { when } from '../format'

const entries = ref<AuditEntry[]>([])
const { error, loading } = usePoll(async () => {
  entries.value = await api.audit()
}, 5000)

function detail(d: unknown) {
  if (!d || typeof d !== 'object') return ''
  return Object.entries(d as Record<string, unknown>)
    .map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`)
    .join(' · ')
}
</script>

<template>
  <div class="page-head"><h1>Audit log</h1><span class="muted">Latest 200 entries. Entries can't be changed or deleted.</span></div>
  <div v-if="error" class="error">{{ error }}</div>
  <div class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
      <tbody>
        <tr v-for="(e, i) in entries" :key="i">
          <td style="white-space: nowrap">{{ when(e.at) }}</td>
          <td class="mono">{{ e.actor }}</td>
          <td><strong>{{ e.action }}</strong></td>
          <td class="mono">{{ e.target }}</td>
          <td class="muted" style="overflow-wrap: anywhere">{{ detail(e.detail) }}</td>
        </tr>
        <tr v-if="!loading && !entries.length"><td colspan="5" class="empty">Nothing yet.</td></tr>
      </tbody>
    </table>
  </div>
</template>
