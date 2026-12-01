<script setup lang="ts">
import { computed, ref } from 'vue'
import { api, type ConfigDeclaration, type Device, type Profile } from '../api'
import { usePoll } from '../poll'
import { ago } from '../format'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const profiles = ref<Profile[]>([])
const devices = ref<Device[]>([])
const { error, refresh } = usePoll(async () => {
  const [p, d] = await Promise.all([api.profiles(), api.devices()])
  profiles.value = p
  devices.value = d.filter((x) => !x.revoked_at)
}, 5000)

// The open editor. name === null means nothing is selected.
const editing = ref<{ isNew: boolean; name: string; enforcement: string; json: string } | null>(null)
const scope = ref<'none' | 'all' | 'some'>('none')
const picked = ref<string[]>([])
const saveError = ref('')
const saved = ref('')
const busy = ref(false)
const deleting = ref(false)

const baseline: ConfigDeclaration[] = [
  { identifier: 'com.linuxmdm.baseline.firewall', domain: 'security.firewall', settings: { enabled: true, default_incoming: 'deny', allow: ['8443/tcp'] } },
  { identifier: 'com.linuxmdm.baseline.screenlock', domain: 'desktop.screenlock', settings: { idle_delay_seconds: 300, lock_delay_seconds: 0 } },
  { identifier: 'com.linuxmdm.baseline.ssh', domain: 'security.ssh', settings: { permit_root_login: 'no', password_authentication: false, x11_forwarding: false, max_auth_tries: 4 } },
  { identifier: 'com.linuxmdm.baseline.packages', domain: 'packages.required', settings: { required: ['curl', 'git'], by_family: { debian: ['unattended-upgrades'], fedora: ['dnf-automatic'] } } },
]

function open(p: Profile) {
  saveError.value = ''
  saved.value = ''
  const decls: ConfigDeclaration[] = p.declarations.map((d) => ({ identifier: d.identifier, domain: d.payload.domain, settings: d.payload.settings }))
  editing.value = { isNew: false, name: p.name, enforcement: p.enforcement, json: JSON.stringify(decls, null, 2) }
  const t = p.targets ?? []
  scope.value = t.includes('all') ? 'all' : t.length ? 'some' : 'none'
  picked.value = t.filter((x) => x !== 'all')
}

function create() {
  saveError.value = ''
  saved.value = ''
  editing.value = { isNew: true, name: profiles.value.length ? '' : 'baseline', enforcement: 'remediate', json: JSON.stringify(baseline, null, 2) }
  scope.value = 'none'
  picked.value = []
}

const current = computed(() => profiles.value.find((p) => p.name === editing.value?.name && !editing.value?.isNew))

function targets(): string[] {
  if (scope.value === 'all') return ['all']
  if (scope.value === 'some') return picked.value
  return []
}

async function save() {
  if (!editing.value) return
  saveError.value = ''
  saved.value = ''
  let decls: ConfigDeclaration[]
  try {
    decls = JSON.parse(editing.value.json)
    if (!Array.isArray(decls)) throw new Error('the declarations must be a JSON array')
  } catch (e) {
    saveError.value = `Declarations are not valid JSON: ${(e as Error).message}`
    return
  }
  busy.value = true
  try {
    const name = editing.value.name.trim()
    await api.putProfile(name, editing.value.enforcement, decls)
    await api.assign(name, targets())
    editing.value.isNew = false
    editing.value.name = name
    saved.value = 'Saved. Devices get the change within seconds.'
    await refresh()
  } catch (e) {
    saveError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

async function remove() {
  if (!editing.value) return
  busy.value = true
  try {
    await api.deleteProfile(editing.value.name)
    editing.value = null
    await refresh()
  } catch (e) {
    saveError.value = (e as Error).message
  } finally {
    busy.value = false
    deleting.value = false
  }
}

function targetLabel(p: Profile) {
  const t = p.targets ?? []
  if (t.includes('all')) return 'All devices'
  if (!t.length) return 'Not assigned'
  return `${t.length} device${t.length === 1 ? '' : 's'}`
}
</script>

<template>
  <div class="page-head">
    <h1>Profiles</h1>
    <button class="primary" @click="create">New profile</button>
  </div>
  <div v-if="error" class="error">{{ error }}</div>

  <div class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead><tr><th>Name</th><th>Mode</th><th>Declarations</th><th>Assigned to</th><th>Updated</th></tr></thead>
      <tbody>
        <tr v-for="p in profiles" :key="p.name" class="clickable" @click="open(p)">
          <td><strong>{{ p.name }}</strong></td>
          <td>{{ p.enforcement }}</td>
          <td>{{ p.declarations.map((d) => d.payload.domain).join(', ') }}</td>
          <td>{{ targetLabel(p) }}</td>
          <td>{{ ago(p.updated_at) }}</td>
        </tr>
        <tr v-if="!profiles.length"><td colspan="5" class="empty">No profiles yet. “New profile” starts from the security baseline.</td></tr>
      </tbody>
    </table>
  </div>

  <div v-if="editing" class="card">
    <h2>{{ editing.isNew ? 'New profile' : `Edit ${editing.name}` }}</h2>
    <div v-if="saveError" class="error">{{ saveError }}</div>
    <div v-if="saved" class="notice">{{ saved }}</div>
    <div class="grid-2">
      <div class="field">
        <label for="pname">Name</label>
        <input id="pname" v-model="editing.name" :disabled="!editing.isNew" placeholder="lowercase-with-dashes" />
      </div>
      <div class="field">
        <label for="penf">Enforcement</label>
        <select id="penf" v-model="editing.enforcement">
          <option value="remediate">remediate: fix drift automatically</option>
          <option value="report">report: only report drift</option>
        </select>
      </div>
    </div>
    <div class="field">
      <label for="pjson">Declarations</label>
      <textarea id="pjson" v-model="editing.json" spellcheck="false" />
      <div class="muted" style="margin-top: 4px">Domains: security.firewall, desktop.screenlock (GNOME only), security.ssh, packages.required. Changing settings bumps the declaration's version.</div>
    </div>
    <div class="field">
      <label>Assign to</label>
      <div class="actions" style="margin-bottom: 8px">
        <label style="font-weight: 400"><input v-model="scope" type="radio" value="all" style="width: auto" /> All devices</label>
        <label style="font-weight: 400"><input v-model="scope" type="radio" value="some" style="width: auto" /> Selected devices</label>
        <label style="font-weight: 400"><input v-model="scope" type="radio" value="none" style="width: auto" /> Nobody yet</label>
      </div>
      <div v-if="scope === 'some'" class="chips" style="gap: 12px">
        <label v-for="d in devices" :key="d.id" style="font-weight: 400">
          <input v-model="picked" type="checkbox" :value="d.id" style="width: auto" /> {{ d.hostname }}
        </label>
      </div>
    </div>
    <div class="actions" style="justify-content: space-between">
      <button v-if="current" class="danger" @click="deleting = true">Delete profile</button>
      <span v-else />
      <div class="actions">
        <button @click="editing = null">Close</button>
        <button class="primary" :disabled="busy || !editing.name.trim()" @click="save">Save and push</button>
      </div>
    </div>
  </div>

  <ConfirmDialog v-if="deleting && editing" :title="`Delete ${editing.name}?`" confirm-label="Delete" danger :busy="busy" @confirm="remove" @cancel="deleting = false">
    <p style="margin: 0">Devices stop receiving these declarations. Settings already applied stay on the devices.</p>
  </ConfirmDialog>
</template>
