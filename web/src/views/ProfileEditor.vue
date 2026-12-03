<script setup lang="ts">
import { setFlash, takeFlash } from '../flash'
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, ApiError, type Device, type Group, type ProfileFile, type SelfService } from '../api'
import { clone, domainInfo, fieldProblem, useCatalog } from '../catalog'
import { download, pendingImport } from '../importState'
import DomainCard from '../components/DomainCard.vue'
import CatalogPicker from '../components/CatalogPicker.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import ScopeList from '../components/ScopeList.vue'
import SelfServiceFields from '../components/SelfServiceFields.vue'

const props = defineProps<{ name?: string }>()
const router = useRouter()
const { catalog, ready } = useCatalog()

interface Decl {
  domain: string
  identifier?: string
  settings: Record<string, unknown>
  open: boolean
}

const isNew = ref(!props.name)
const exists = ref(false)
const name = ref(props.name ?? '')
const enforcement = ref<'report' | 'remediate'>('report')
const decls = ref<Decl[]>([])
const scope = ref<'none' | 'all' | 'some'>('none')
const picked = ref<string[]>([])
const excluded = ref<string[]>([])
const showExclusions = ref(false)
const devices = ref<Device[]>([])
const groupList = ref<Group[]>([])
const selfService = ref<SelfService | undefined>()

const tab = ref<'form' | 'yaml'>('form')
const yamlText = ref('')
const yamlDirty = ref(false)

const error = ref('')
const notice = ref(takeFlash())
const busy = ref(false)
const loading = ref(true)
const picking = ref(false)
const deleting = ref(false)
const fileInput = ref<HTMLInputElement | null>(null)

function targets(): string[] {
  if (scope.value === 'all') return ['all']
  if (scope.value === 'some') return picked.value
  return []
}

function setTargets(t: string[] | undefined) {
  t = t ?? []
  scope.value = t.includes('all') ? 'all' : t.length ? 'some' : 'none'
  picked.value = t.filter((x) => x !== 'all')
}

function exclusions(): string[] {
  return scope.value === 'none' ? [] : excluded.value
}

function setExclusions(x: string[] | undefined) {
  excluded.value = x ?? []
  showExclusions.value = excluded.value.length > 0
}

function toFile(): ProfileFile {
  return {
    name: name.value.trim(),
    enforcement: enforcement.value,
    declarations: decls.value.map((d) => ({ identifier: d.identifier, domain: d.domain, settings: d.settings })),
    targets: targets(),
    exclusions: exclusions(),
    self_service: selfService.value,
  }
}

function load(pf: ProfileFile, open = false) {
  if (isNew.value) name.value = pf.name
  enforcement.value = pf.enforcement === 'remediate' ? 'remediate' : 'report'
  decls.value = pf.declarations.map((d) => ({ domain: d.domain, identifier: d.identifier, settings: (d.settings as Record<string, unknown>) ?? {}, open }))
  if (pf.targets) setTargets(pf.targets)
  if (pf.targets) setExclusions(pf.exclusions)
  selfService.value = pf.self_service
}

onMounted(async () => {
  try {
    await ready
    const [ds, gs] = await Promise.all([api.devices(), api.groups()])
    devices.value = ds.filter((d) => !d.revoked_at)
    groupList.value = gs
    if (props.name) {
      const p = (await api.profiles()).find((x) => x.name === props.name)
      if (!p) {
        error.value = `There is no profile called ${props.name}.`
        return
      }
      exists.value = true
      enforcement.value = p.enforcement
      decls.value = p.declarations.map((d) => ({ domain: d.payload.domain, identifier: d.identifier, settings: (d.payload.settings as Record<string, unknown>) ?? {}, open: false }))
      setTargets(p.targets)
      setExclusions(p.exclusions)
      selfService.value = p.self_service
    }
    if (pendingImport.value) {
      const { file, filename } = pendingImport.value
      pendingImport.value = null
      load(file, false)
      notice.value = `Loaded ${filename}. Review it, then save to push it to devices.`
    }
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
})

const added = computed(() => decls.value.map((d) => d.domain))
const problemCount = computed(() =>
  decls.value.reduce((n, d) => n + (domainInfo(d.domain)?.fields.filter((f) => fieldProblem(f, d.settings[f.key])).length ?? 0), 0),
)

function addDomain(domain: string) {
  picking.value = false
  for (const d of decls.value) d.open = false
  decls.value.push({ domain, settings: clone(domainInfo(domain)?.recommended ?? {}) as Record<string, unknown>, open: true })
}

async function switchTab(to: 'form' | 'yaml') {
  if (to === tab.value) return
  error.value = ''
  if (to === 'yaml') {
    try {
      yamlText.value = await api.renderYAML(toFile())
      yamlDirty.value = false
      tab.value = 'yaml'
    } catch (e) {
      error.value = (e as Error).message
    }
    return
  }
  if (await applyYAML()) tab.value = 'form'
}

// applyYAML reads the YAML editor into the form. It returns false and
// shows the error if the YAML isn't valid.
async function applyYAML(): Promise<boolean> {
  if (!yamlDirty.value) return true
  try {
    const pf = await api.parseYAML(yamlText.value)
    if (!isNew.value && pf.name !== name.value) {
      error.value = `The YAML is for profile “${pf.name}”, but you are editing “${name.value}”. Change the name back, or upload it from the Profiles page.`
      return false
    }
    load(pf)
    if (!pf.assign_to?.length) {
      setTargets([])
      setExclusions([])
    }
    yamlDirty.value = false
    return true
  } catch (e) {
    error.value = `YAML: ${(e as Error).message}`
    return false
  }
}

async function onFile(e: Event) {
  const input = e.target as HTMLInputElement
  const f = input.files?.[0]
  input.value = ''
  if (!f) return
  error.value = ''
  notice.value = ''
  try {
    const text = await f.text()
    const pf = await api.parseYAML(text)
    if (!isNew.value && pf.name !== name.value) {
      error.value = `${f.name} is for profile “${pf.name}”, not “${name.value}”. Upload it from the Profiles page instead.`
      return
    }
    load(pf)
    if (tab.value === 'yaml') {
      yamlText.value = text
      yamlDirty.value = false
    }
    notice.value = `Loaded ${f.name}. Review it, then save to push it to devices.`
  } catch (err) {
    error.value = `${f.name}: ${(err as Error).message}`
  }
}

async function downloadYAML() {
  error.value = ''
  try {
    if (tab.value === 'yaml' && !(await applyYAML())) return
    download(`${name.value.trim() || 'profile'}.yaml`, await api.renderYAML(toFile()))
  } catch (e) {
    error.value = (e as Error).message
  }
}

async function save() {
  error.value = ''
  notice.value = ''
  if (tab.value === 'yaml' && !(await applyYAML())) return
  if (problemCount.value) {
    error.value = 'Fix the highlighted settings first.'
    for (const d of decls.value) d.open = !!domainInfo(d.domain)?.fields.some((f) => fieldProblem(f, d.settings[f.key])) || d.open
    tab.value = 'form'
    return
  }
  busy.value = true
  try {
    const n = name.value.trim()
    if (isNew.value && !exists.value && (await api.profiles()).some((p) => p.name === n)) {
      error.value = `A profile called ${n} already exists. Pick another name, or open that profile to change it.`
      return
    }
    await api.putProfile(n, enforcement.value, toFile().declarations, selfService.value)
    await api.assign(n, targets(), exclusions())
    notice.value = targets().length ? 'Saved. Assigned devices get the change within seconds.' : 'Saved. Assign it to devices to push it.'
    if (isNew.value) {
      isNew.value = false
      exists.value = true
      setFlash(notice.value)
      router.replace(`/profiles/edit/${encodeURIComponent(n)}`)
    }
  } catch (e) {
    error.value = e instanceof ApiError && e.code === 'conflict' ? `Not saved: ${e.message}` : (e as Error).message
  } finally {
    busy.value = false
  }
}

async function remove() {
  busy.value = true
  try {
    await api.deleteProfile(name.value)
    router.push('/profiles')
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
    deleting.value = false
  }
}
</script>

<template>
  <div class="page-head">
    <div>
      <RouterLink to="/profiles" class="muted">← Profiles</RouterLink>
      <h1 style="margin-top: 4px">{{ isNew ? 'New profile' : name }}</h1>
    </div>
    <div class="actions">
      <input ref="fileInput" type="file" accept=".yaml,.yml,application/yaml,text/yaml" hidden @change="onFile" />
      <button type="button" @click="fileInput?.click()">Upload YAML</button>
      <button type="button" @click="downloadYAML">Download YAML</button>
      <button class="primary" :disabled="busy || !name.trim() || loading" @click="save">{{ busy ? 'Saving…' : 'Save and push' }}</button>
    </div>
  </div>
  <div v-if="error" class="error" role="alert">{{ error }}</div>
  <div v-if="notice" class="notice">{{ notice }}</div>

  <div v-if="loading" class="card empty">Loading…</div>
  <template v-else>
    <div class="card">
      <div class="grid-2" style="gap: 16px">
        <div class="field">
          <label for="pname">Name</label>
          <input id="pname" v-model="name" :disabled="!isNew" placeholder="lowercase-with-dashes, e.g. workstations" autocomplete="off" />
        </div>
        <div class="field">
          <label id="enf-label">Enforcement</label>
          <div class="segmented wide" role="radiogroup" aria-labelledby="enf-label">
            <button type="button" :class="{ active: enforcement === 'report' }" :aria-pressed="enforcement === 'report'" @click="enforcement = 'report'">Report only</button>
            <button type="button" :class="{ active: enforcement === 'remediate' }" :aria-pressed="enforcement === 'remediate'" @click="enforcement = 'remediate'">Enforce (fix drift)</button>
          </div>
          <p class="help">{{ enforcement === 'report' ? 'Devices report what differs and change nothing. A safe first step.' : 'Devices apply the settings and put them back if they change.' }}</p>
        </div>
      </div>
      <div class="field" style="margin-bottom: 0">
        <label id="assign-label">Assign to</label>
        <div class="segmented" role="radiogroup" aria-labelledby="assign-label">
          <button type="button" :class="{ active: scope === 'all' }" @click="scope = 'all'">All devices</button>
          <button type="button" :class="{ active: scope === 'some' }" @click="scope = 'some'">Selected groups and devices</button>
          <button type="button" :class="{ active: scope === 'none' }" @click="scope = 'none'">Nobody yet</button>
        </div>
        <ScopeList v-if="scope === 'some'" v-model="picked" :groups="groupList" :devices="devices" label="Assign to" />
        <template v-if="scope !== 'none'">
          <button v-if="!showExclusions" type="button" class="link-button" @click="showExclusions = true">+ Exclude groups or devices</button>
          <div v-else class="exclusions">
            <label>Except</label>
            <p class="help">Excluded devices never get this profile, even when a target includes them.</p>
            <ScopeList v-model="excluded" :groups="groupList" :devices="devices" label="Exclude" />
          </div>
        </template>
      </div>
    </div>
    <SelfServiceFields v-model="selfService" kind="profile" :fallback-name="name" />

    <div class="tabs" role="tablist">
      <button role="tab" :aria-selected="tab === 'form'" :class="{ active: tab === 'form' }" @click="switchTab('form')">Restrictions ({{ decls.length }})</button>
      <button role="tab" :aria-selected="tab === 'yaml'" :class="{ active: tab === 'yaml' }" @click="switchTab('yaml')">YAML</button>
    </div>

    <template v-if="tab === 'form'">
      <DomainCard
        v-for="(d, i) in decls"
        :key="d.domain"
        v-model:settings="d.settings"
        v-model:open="d.open"
        :domain="d.domain"
        :info="domainInfo(d.domain)"
        @remove="decls.splice(i, 1)"
      />
      <div v-if="!decls.length" class="card empty">
        <p style="margin: 0 0 12px">This profile has no restrictions yet.</p>
        <button class="primary" @click="picking = true">Add a restriction</button>
      </div>
      <button v-else class="add-domain" @click="picking = true">+ Add a restriction</button>
    </template>

    <div v-else class="card">
      <p class="muted" style="margin-top: 0">The same format as <code>mdmctl profile apply -f FILE.yaml</code>. Changes here show up in the form when you switch back, and are checked against the catalog.</p>
      <textarea v-model="yamlText" spellcheck="false" aria-label="Profile YAML" style="min-height: 480px" @input="yamlDirty = true" />
    </div>
  </template>

  <div v-if="exists" class="danger-zone">
    <button class="danger" @click="deleting = true">Delete profile</button>
  </div>

  <CatalogPicker v-if="picking && catalog" :catalog="catalog" :added="added" @pick="addDomain" @close="picking = false" />
  <ConfirmDialog v-if="deleting" :title="`Delete ${name}?`" confirm-label="Delete" danger :busy="busy" @confirm="remove" @cancel="deleting = false">
    <p style="margin: 0">Devices stop receiving these restrictions. Settings already applied stay on the devices.</p>
  </ConfirmDialog>
</template>
