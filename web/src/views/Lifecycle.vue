<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, type ImportResult, type LifecycleSettings, type Ownership, type Prestage, type PrestageRequest } from '../api'
import { canEdit, isAdmin } from '../session'
import { ago } from '../format'
import { offboardingNames, ownershipNames } from '../lifecycle'
import StateBadge from '../components/StateBadge.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const error = ref('')
const loading = ref(true)

// --- settings ---
const settings = ref<LifecycleSettings | null>(null)
const draft = ref<LifecycleSettings | null>(null)
const savedNotice = ref('')
const savingSettings = ref(false)
const dirty = computed(() => JSON.stringify(settings.value) !== JSON.stringify(draft.value))
async function saveSettings() {
  if (!draft.value) return
  savingSettings.value = true
  error.value = ''
  savedNotice.value = ''
  try {
    settings.value = await api.putLifecycle(draft.value)
    draft.value = { ...settings.value }
    savedNotice.value = 'Saved.'
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    savingSettings.value = false
  }
}

// --- pre-stage ---
const prestages = ref<Prestage[]>([])
const showClaimed = ref(false)
const shown = computed(() => (showClaimed.value ? prestages.value : prestages.value.filter((p) => p.state === 'prestaged')))
const claimed = computed(() => prestages.value.filter((p) => p.state !== 'prestaged').length)

const blank = (): PrestageRequest => ({ serial: '', machine_id: '', hostname: '', user: '', ownership: 'company', asset_tag: '', groups: [], note: '' })
const editing = ref<Prestage | 'new' | null>(null)
const form = ref<PrestageRequest>(blank())
const groupsText = ref('')
const formError = ref('')
const busy = ref(false)
function edit(p: Prestage | 'new') {
  editing.value = p
  formError.value = ''
  if (p === 'new') {
    form.value = blank()
    groupsText.value = ''
  } else {
    form.value = {
      serial: p.serial, machine_id: p.machine_id, hostname: p.hostname,
      user: p.owner?.user_name ?? p.user_id, ownership: p.ownership, asset_tag: p.asset_tag,
      groups: p.groups ?? [], note: p.note,
    }
    groupsText.value = (p.groups ?? []).join(', ')
  }
}
async function savePrestage() {
  formError.value = ''
  busy.value = true
  try {
    const body = { ...form.value, groups: groupsText.value.split(/[,;]/).map((g) => g.trim()).filter(Boolean) }
    if (editing.value === 'new') await api.createPrestage(body)
    else if (editing.value) await api.updatePrestage(editing.value.id, body)
    prestages.value = await api.prestages()
    editing.value = null
  } catch (e) {
    formError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}
const deleting = ref<Prestage | null>(null)
async function deletePrestage() {
  if (!deleting.value) return
  busy.value = true
  try {
    await api.deletePrestage(deleting.value.id)
    prestages.value = await api.prestages()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
    deleting.value = null
  }
}
const matchText = (p: Prestage) =>
  [p.serial && `serial ${p.serial}`, p.machine_id && `machine ID ${p.machine_id.slice(0, 12)}…`, p.hostname && `hostname ${p.hostname}`].filter(Boolean).join(' · ')

// --- CSV imports ---
type Kind = 'prestage' | 'assignments'
const importing = ref<Kind | null>(null)
const csv = ref('')
const result = ref<ImportResult | null>(null)
const importError = ref('')
const examples: Record<Kind, string> = {
  prestage: 'serial,machine_id,hostname,user,ownership,asset_tag,groups,note\nPF3ABC12,,,ann@example.com,company,IT-0042,finance;laptops,\n,,pi-lab-07,,shared,,lab,Raspberry Pi in the lab',
  assignments: 'device,user,ownership,asset_tag\nlab-pi-07,ann@example.com,shared,IT-0107\ndev_3f9a1c2b4d5e6f708192,none,,',
}
function startImport(k: Kind) {
  importing.value = k
  csv.value = ''
  result.value = null
  importError.value = ''
}
async function readFile(ev: Event) {
  const f = (ev.target as HTMLInputElement).files?.[0]
  if (f) csv.value = await f.text()
}
async function runImport(dry: boolean) {
  if (!importing.value) return
  busy.value = true
  importError.value = ''
  try {
    result.value = importing.value === 'prestage' ? await api.importPrestage(csv.value, dry) : await api.importAssignments(csv.value, dry)
    if (!dry && importing.value === 'prestage') prestages.value = await api.prestages()
  } catch (e) {
    importError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

onMounted(async () => {
  try {
    const [l, p] = await Promise.all([api.lifecycle(), api.prestages()])
    settings.value = l
    draft.value = { ...l }
    prestages.value = p
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
})
</script>

<template>
  <div class="page-head">
    <h1>Lifecycle</h1>
    <div v-if="canEdit" class="actions">
      <button @click="startImport('assignments')">Import assignments</button>
      <button @click="startImport('prestage')">Import pre-stage CSV</button>
      <button class="primary" @click="edit('new')">Pre-stage a device</button>
    </div>
  </div>
  <p class="muted" style="margin-top: -6px">How devices join, change hands and leave. Pre-stage devices before they enroll, set what happens when someone leaves, and assign devices in bulk.</p>
  <div v-if="error" class="error">{{ error }}</div>
  <div v-if="loading" class="card empty">Loading…</div>

  <template v-else>
    <div class="card table-wrap" style="padding: 4px 6px">
      <table>
        <thead><tr><th>Matches by</th><th>User</th><th>Ownership</th><th>Groups</th><th>State</th><th>Added</th><th /></tr></thead>
        <tbody>
          <tr v-for="p in shown" :key="p.id">
            <td>{{ matchText(p) }}<div v-if="p.note" class="muted small">{{ p.note }}</div></td>
            <td>
              <RouterLink v-if="p.owner" :to="`/users/${p.owner.id}`">{{ p.owner.display_name || p.owner.user_name }}</RouterLink>
              <span v-else class="muted">—</span>
            </td>
            <td>{{ ownershipNames[p.ownership] ?? p.ownership }}<div v-if="p.asset_tag" class="muted small mono">{{ p.asset_tag }}</div></td>
            <td>{{ p.groups?.length ? p.groups.join(', ') : '—' }}</td>
            <td>
              <StateBadge :state="p.state" />
              <div v-if="p.claimed_by" class="small"><RouterLink :to="`/devices/${p.claimed_by}`">device</RouterLink> <span class="muted">{{ ago(p.claimed_at) }}</span></div>
            </td>
            <td class="muted">{{ ago(p.created_at) }}</td>
            <td style="text-align: right; white-space: nowrap">
              <template v-if="canEdit && p.state === 'prestaged'">
                <button class="ghost" style="color: var(--accent)" @click="edit(p)">Edit</button>
                <button class="ghost" @click="deleting = p">Delete</button>
              </template>
            </td>
          </tr>
          <tr v-if="!shown.length"><td colspan="7" class="empty">No devices waiting to enroll. Pre-stage one so it gets its user, groups and profiles the moment it enrolls.</td></tr>
        </tbody>
      </table>
    </div>
    <label v-if="claimed" class="check" style="margin: -4px 0 16px"><input v-model="showClaimed" type="checkbox" /><span>Show {{ claimed }} already enrolled</span></label>

    <div v-if="draft" class="card">
      <h2>Settings</h2>
      <div v-if="savedNotice && !dirty" class="notice">{{ savedNotice }}</div>
      <div class="fields">
        <div class="field">
          <label for="inact">Inactive after (days without a check-in)</label>
          <input id="inact" v-model.number="draft.inactive_days" type="number" min="1" max="365" :disabled="!isAdmin" />
          <p class="help">Inactive devices show on the Devices page and in the smart group field <span class="mono">device.state</span>.</p>
        </div>
        <div class="field">
          <label for="off">When a user is deprovisioned</label>
          <select id="off" v-model="draft.offboarding" :disabled="!isAdmin">
            <option v-for="(n, k) in offboardingNames" :key="k" :value="k">{{ n }}</option>
          </select>
          <p class="help">Applies to the devices assigned to them, whether you deprovision them here or Okta does.</p>
        </div>
        <div class="field">
          <label for="lmsg">Default Lost mode message</label>
          <input id="lmsg" v-model="draft.lost_message" :disabled="!isAdmin" />
        </div>
        <div class="field">
          <label for="lph">Default Lost mode phone number</label>
          <input id="lph" v-model="draft.lost_phone" :disabled="!isAdmin" placeholder="optional" />
        </div>
      </div>
      <label class="check"><input v-model="draft.reenroll_keep_user" type="checkbox" :disabled="!isAdmin" /><span>Keep the user on re-enrollment<span class="help" style="display: block">When a machine enrolls again, the new record keeps the earlier record's user, ownership, asset tag and static groups.</span></span></label>
      <label class="check"><input v-model="draft.auto_assign" type="checkbox" :disabled="!isAdmin" /><span>Assign devices to the user who logs in<span class="help" style="display: block">An unassigned device is given to the console user whose user name or email matches its last desktop login. Otherwise the match is only suggested on the device page.</span></span></label>
      <div v-if="isAdmin" class="row" style="margin: 8px 0 0">
        <button class="primary" :disabled="!dirty || savingSettings" @click="saveSettings">Save settings</button>
        <button v-if="dirty" @click="draft = settings && { ...settings }">Undo</button>
      </div>
    </div>
  </template>

  <div v-if="editing" class="modal-back" @click.self="editing = null">
    <form class="modal" role="dialog" aria-modal="true" @submit.prevent="savePrestage">
      <h2>{{ editing === 'new' ? 'Pre-stage a device' : 'Edit pre-stage record' }}</h2>
      <div v-if="formError" class="error">{{ formError }}</div>
      <p class="muted" style="margin-top: 0">Give at least one of serial, machine ID or hostname. The first enrolling device that matches (in that order) takes this record.</p>
      <div class="fields">
        <div class="field"><label for="ps">Serial number</label><input id="ps" v-model="form.serial" autocomplete="off" /></div>
        <div class="field"><label for="pm">Machine ID</label><input id="pm" v-model="form.machine_id" class="mono" autocomplete="off" placeholder="/etc/machine-id" /></div>
        <div class="field"><label for="ph">Hostname</label><input id="ph" v-model="form.hostname" autocomplete="off" /></div>
        <div class="field"><label for="pu">User</label><input id="pu" v-model="form.user" autocomplete="off" placeholder="user name or email" /></div>
        <div class="field">
          <label for="po">Ownership</label>
          <select id="po" v-model="form.ownership">
            <option v-for="(n, k) in ownershipNames" :key="k" :value="k as Ownership">{{ n }}</option>
          </select>
        </div>
        <div class="field"><label for="pa">Asset tag</label><input id="pa" v-model="form.asset_tag" autocomplete="off" /></div>
      </div>
      <div class="field"><label for="pg">Static groups</label><input id="pg" v-model="groupsText" placeholder="finance, laptops" /><p class="help">Comma separated names of existing static groups.</p></div>
      <div class="field"><label for="pn">Note</label><input id="pn" v-model="form.note" /></div>
      <div class="foot">
        <button type="button" @click="editing = null">Cancel</button>
        <button class="primary" :disabled="busy || !(form.serial.trim() || form.machine_id.trim() || form.hostname.trim())">Save</button>
      </div>
    </form>
  </div>

  <div v-if="importing" class="modal-back" @click.self="importing = null">
    <div class="modal wide" role="dialog" aria-modal="true">
      <h2>{{ importing === 'prestage' ? 'Import pre-stage records' : 'Import device assignments' }}</h2>
      <div v-if="importError" class="error">{{ importError }}</div>
      <p class="muted" style="margin-top: 0">
        <template v-if="importing === 'prestage'">One device per row. <span class="mono">user</span> is a user name or email; <span class="mono">groups</span> are separated by semicolons.</template>
        <template v-else><span class="mono">device</span> is a device ID, hostname or serial. <span class="mono">user</span> is a user name or email, <span class="mono">none</span> to unassign, or empty to keep. Empty ownership and asset tag keep theirs.</template>
        Check first: a dry run changes nothing.
      </p>
      <div class="field">
        <input type="file" accept=".csv,text/csv" aria-label="CSV file" @change="readFile" />
      </div>
      <div class="field">
        <textarea v-model="csv" rows="7" class="mono" :placeholder="examples[importing]" aria-label="CSV" />
      </div>
      <div v-if="result" class="notice">
        {{ result.dry_run ? 'Dry run:' : 'Imported:' }} {{ result.done }} row{{ result.done === 1 ? '' : 's' }} {{ result.dry_run ? 'would work' : 'done' }}<template v-if="result.failed">, {{ result.failed }} failed</template>.
      </div>
      <div v-if="result?.rows.length" class="table-wrap" style="max-height: 220px; overflow: auto">
        <table>
          <thead><tr><th>Line</th><th>Result</th></tr></thead>
          <tbody>
            <tr v-for="r in result.rows" :key="r.line">
              <td>{{ r.line }}</td>
              <td :style="r.ok ? '' : 'color: var(--bad)'">{{ r.ok ? r.result : r.error }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="foot">
        <button @click="importing = null">Close</button>
        <button :disabled="busy || !csv.trim()" @click="runImport(true)">Dry run</button>
        <button class="primary" :disabled="busy || !csv.trim()" @click="runImport(false)">Import</button>
      </div>
    </div>
  </div>

  <ConfirmDialog v-if="deleting" title="Delete this pre-stage record?" confirm-label="Delete" danger :busy="busy" @confirm="deletePrestage" @cancel="deleting = null">
    <p style="margin: 0">A device that enrolls later is no longer matched to it.</p>
  </ConfirmDialog>
</template>

<style scoped>
.modal { max-height: 92vh; overflow: auto; }
.modal.wide { width: min(720px, 94vw); }
</style>
