<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Attribute } from '../api'
import { usePoll } from '../poll'
import { ago } from '../format'

const router = useRouter()
const attrs = ref<Attribute[]>([])
const { error, loading } = usePoll(async () => {
  attrs.value = await api.attributes()
}, 5000)

const inputNames: Record<string, string> = { script: 'Script', text: 'Text field', popup: 'Pop-up menu' }

function open(a: Attribute) {
  router.push(`/attributes/edit/${encodeURIComponent(a.name)}`)
}
</script>

<template>
  <div class="page-head">
    <h1>Extension attributes</h1>
    <div class="actions">
      <button class="primary" @click="router.push('/attributes/new')">New attribute</button>
    </div>
  </div>
  <p class="muted" style="margin-top: -6px">Extra inventory you define. Script attributes run on every device about once an hour and report what the script prints (inside <code>&lt;result&gt;&lt;/result&gt;</code> if it uses them). Text and pop-up attributes are filled in by an admin on the device page. Smart groups can use any of them.</p>
  <div v-if="error" class="error">{{ error }}</div>
  <div class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead><tr><th>Name</th><th>Input</th><th>Type</th><th>Status</th><th>Updated</th></tr></thead>
      <tbody>
        <tr v-for="a in attrs" :key="a.name" class="clickable" tabindex="0" @click="open(a)" @keydown.enter="open(a)">
          <td><strong>{{ a.name }}</strong><div v-if="a.description" class="muted small">{{ a.description }}</div></td>
          <td>{{ inputNames[a.input_type] }}</td>
          <td>{{ a.data_type }}</td>
          <td><span class="badge" :class="a.enabled ? 'ok' : 'idle'">{{ a.enabled ? 'Enabled' : 'Disabled' }}</span></td>
          <td>{{ ago(a.updated_at) }}</td>
        </tr>
        <tr v-if="!attrs.length && !loading"><td colspan="5" class="empty">No extension attributes yet.</td></tr>
      </tbody>
    </table>
  </div>
</template>
