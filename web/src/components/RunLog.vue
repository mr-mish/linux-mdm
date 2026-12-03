<script setup lang="ts">
import { ref } from 'vue'
import type { PolicyRun } from '../api'
import { ago, when } from '../format'
import { triggerNames } from '../policy'
import StateBadge from './StateBadge.vue'

// RunLog lists policy runs, newest first, with their output on demand.
const props = defineProps<{ runs: PolicyRun[]; showDevice?: boolean; showPolicy?: boolean; deviceName?: (id: string) => string }>()
const open = ref<number | null>(null)
const took = (r: PolicyRun) => {
  const s = Math.round((new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000)
  return s < 1 ? '<1s' : s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`
}
const cols = 5 + (props.showDevice ? 1 : 0) + (props.showPolicy ? 1 : 0)
</script>

<template>
  <table class="runlog">
    <thead>
      <tr>
        <th v-if="showPolicy">Policy</th>
        <th v-if="showDevice">Device</th>
        <th>Trigger</th>
        <th>User</th>
        <th>Status</th>
        <th>When</th>
        <th />
      </tr>
    </thead>
    <tbody>
      <template v-for="r in runs" :key="r.id">
        <tr>
          <td v-if="showPolicy"><RouterLink :to="`/policies/edit/${encodeURIComponent(r.policy)}`">{{ r.policy }}</RouterLink> <span class="muted small">v{{ r.version }}</span></td>
          <td v-if="showDevice"><RouterLink :to="`/devices/${encodeURIComponent(r.device_id)}`">{{ deviceName ? deviceName(r.device_id) : r.device_id }}</RouterLink></td>
          <td>{{ triggerNames[r.trigger] ?? r.trigger }}</td>
          <td>{{ r.user || '—' }}</td>
          <td><StateBadge :state="r.status" /></td>
          <td :title="when(r.started_at)">{{ ago(r.finished_at) }} <span class="muted small">· {{ took(r) }}</span></td>
          <td style="text-align: right">
            <button type="button" class="ghost" :aria-expanded="open === r.id" @click="open = open === r.id ? null : r.id">{{ open === r.id ? 'Hide output' : 'Output' }}</button>
          </td>
        </tr>
        <tr v-if="open === r.id" class="output-row">
          <td :colspan="cols"><pre>{{ r.output || '(no output)' }}</pre></td>
        </tr>
      </template>
      <tr v-if="!runs.length"><td :colspan="cols" class="empty">No runs yet.</td></tr>
    </tbody>
  </table>
</template>

<style scoped>
.output-row td { background: var(--surface-2); }
pre { margin: 0; max-height: 360px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
</style>
