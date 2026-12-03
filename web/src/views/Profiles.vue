<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Profile } from '../api'
import { usePoll } from '../poll'
import { ago } from '../format'
import { domainTitle, useCatalog } from '../catalog'
import { pendingImport } from '../importState'

const router = useRouter()
useCatalog()
const profiles = ref<Profile[]>([])
const { error } = usePoll(async () => {
  profiles.value = await api.profiles()
}, 5000)

const uploadError = ref('')
const fileInput = ref<HTMLInputElement | null>(null)

async function onFile(e: Event) {
  const input = e.target as HTMLInputElement
  const f = input.files?.[0]
  input.value = ''
  if (!f) return
  uploadError.value = ''
  try {
    const file = await api.parseYAML(await f.text())
    pendingImport.value = { file, filename: f.name }
    const existing = profiles.value.some((p) => p.name === file.name)
    router.push(existing ? `/profiles/edit/${encodeURIComponent(file.name)}` : '/profiles/new')
  } catch (err) {
    uploadError.value = `${f.name}: ${(err as Error).message}`
  }
}

function scopeLabel(list: string[]) {
  const groups = list.filter((x) => x.startsWith('group:')).map((x) => x.slice(6))
  const devs = list.length - groups.length
  const parts = [...groups]
  if (devs) parts.push(`${devs} device${devs === 1 ? '' : 's'}`)
  return parts.join(', ')
}

function targetLabel(p: Profile) {
  const t = p.targets ?? []
  if (!t.length) return 'Not assigned'
  const base = t.includes('all') ? 'All devices' : scopeLabel(t)
  const x = p.exclusions ?? []
  return x.length ? `${base}, except ${scopeLabel(x)}` : base
}

function open(p: Profile) {
  router.push(`/profiles/edit/${encodeURIComponent(p.name)}`)
}
</script>

<template>
  <div class="page-head">
    <h1>Profiles</h1>
    <div class="actions">
      <input ref="fileInput" type="file" accept=".yaml,.yml,application/yaml,text/yaml" hidden @change="onFile" />
      <button @click="fileInput?.click()">Upload YAML</button>
      <button class="primary" @click="router.push('/profiles/new')">New profile</button>
    </div>
  </div>
  <div v-if="error" class="error">{{ error }}</div>
  <div v-if="uploadError" class="error" role="alert">{{ uploadError }}</div>

  <div class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead><tr><th>Name</th><th>Mode</th><th>Restrictions</th><th>Assigned to</th><th>Updated</th></tr></thead>
      <tbody>
        <tr v-for="p in profiles" :key="p.name" class="clickable" tabindex="0" @click="open(p)" @keydown.enter="open(p)">
          <td><strong>{{ p.name }}</strong> <span v-if="p.self_service" class="badge" title="Devices get it when their user installs it">Self Service</span></td>
          <td><span class="badge" :class="p.enforcement === 'remediate' ? 'info' : 'idle'">{{ p.enforcement === 'remediate' ? 'Enforce' : 'Report only' }}</span></td>
          <td>{{ p.declarations.map((d) => domainTitle(d.payload.domain)).join(', ') }}</td>
          <td>{{ targetLabel(p) }}</td>
          <td>{{ ago(p.updated_at) }}</td>
        </tr>
        <tr v-if="!profiles.length"><td colspan="5" class="empty">No profiles yet. Create one with “New profile”, or upload a YAML file.</td></tr>
      </tbody>
    </table>
  </div>
</template>
