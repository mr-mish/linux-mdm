<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Policy } from '../api'
import { usePoll } from '../poll'
import { ago } from '../format'
import { frequencyNames, triggerList } from '../policy'

const router = useRouter()
const policies = ref<Policy[]>([])
const { error, loading } = usePoll(async () => {
  policies.value = await api.policies()
}, 5000)

function open(p: Policy) {
  router.push(`/policies/edit/${encodeURIComponent(p.name)}`)
}

function does(p: Policy): string {
  const parts: string[] = []
  const s = p.spec
  if (s.packages?.length) parts.push('packages')
  if (s.scripts?.length) parts.push(s.scripts.length === 1 ? '1 script' : `${s.scripts.length} scripts`)
  if (s.files) parts.push('files and processes')
  if (s.maintenance?.update_inventory) parts.push('inventory update')
  return parts.join(', ')
}
</script>

<template>
  <div class="page-head">
    <h1>Policies</h1>
    <div class="actions">
      <button class="primary" @click="router.push('/policies/new')">New policy</button>
    </div>
  </div>
  <p class="muted" style="margin-top: -6px">Work devices run on their own when something happens (a check-in, a login, startup, a custom event), as often as the policy's frequency allows. Each run reports its output, which you can read here and on the device page.</p>
  <div v-if="error" class="error">{{ error }}</div>
  <div class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead><tr><th>Name</th><th>Triggers</th><th>Frequency</th><th>Scope</th><th>Status</th><th>Updated</th></tr></thead>
      <tbody>
        <tr v-for="p in policies" :key="p.name" class="clickable" tabindex="0" @click="open(p)" @keydown.enter="open(p)">
          <td><strong>{{ p.name }}</strong> <span v-if="p.self_service" class="badge">Self Service</span><div class="muted small">{{ [p.category, does(p)].filter(Boolean).join(' · ') }}</div></td>
          <td>{{ triggerList(p.triggers, p.custom_event) }}</td>
          <td>{{ frequencyNames[p.frequency] ?? p.frequency }}</td>
          <td>{{ p.devices }} device{{ p.devices === 1 ? '' : 's' }}</td>
          <td><span class="badge" :class="p.enabled ? 'ok' : 'idle'">{{ p.enabled ? 'Enabled' : 'Disabled' }}</span></td>
          <td>{{ ago(p.updated_at) }}</td>
        </tr>
        <tr v-if="!policies.length && !loading"><td colspan="6" class="empty">No policies yet. Add a <RouterLink to="/scripts">script</RouterLink> first if the policy should run one.</td></tr>
      </tbody>
    </table>
  </div>
</template>
