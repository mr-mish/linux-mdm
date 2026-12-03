<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Script } from '../api'
import { usePoll } from '../poll'
import { ago } from '../format'

const router = useRouter()
const scripts = ref<Script[]>([])
const { error, loading } = usePoll(async () => {
  scripts.value = await api.scripts()
}, 5000)

function open(s: Script) {
  router.push(`/scripts/edit/${encodeURIComponent(s.name)}`)
}
</script>

<template>
  <div class="page-head">
    <h1>Scripts</h1>
    <div class="actions">
      <button class="primary" @click="router.push('/scripts/new')">New script</button>
    </div>
  </div>
  <p class="muted" style="margin-top: -6px">The script library. Policies run these scripts as root, with <code>$1</code> set to <code>/</code>, <code>$2</code> to the hostname, <code>$3</code> to the logged-in user and <code>$4</code> to <code>$11</code> to values the policy sets.</p>
  <div v-if="error" class="error">{{ error }}</div>
  <div class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead><tr><th>Name</th><th>Category</th><th>Parameters</th><th>Limited to</th><th>Updated</th></tr></thead>
      <tbody>
        <tr v-for="s in scripts" :key="s.name" class="clickable" tabindex="0" @click="open(s)" @keydown.enter="open(s)">
          <td><strong>{{ s.name }}</strong><div v-if="s.notes" class="muted small">{{ s.notes.split('\n')[0] }}</div></td>
          <td>{{ s.category || '—' }}</td>
          <td>{{ s.parameters?.filter(Boolean).length || '—' }}</td>
          <td>{{ s.os_ids?.length ? s.os_ids.join(', ') : 'Any OS' }}</td>
          <td>{{ ago(s.updated_at) }}</td>
        </tr>
        <tr v-if="!scripts.length && !loading"><td colspan="5" class="empty">No scripts yet.</td></tr>
      </tbody>
    </table>
  </div>
</template>
