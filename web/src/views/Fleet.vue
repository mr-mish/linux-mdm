<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Device, type Versions } from '../api'
import { usePoll } from '../poll'
import { ago, states } from '../format'
import StateBadge from '../components/StateBadge.vue'

const router = useRouter()
const devices = ref<Device[]>([])
const versions = ref<Versions | null>(null)
const { error, loading } = usePoll(async () => {
  const [d, v] = await Promise.all([api.devices(), api.versions()])
  devices.value = d
  versions.value = v
})

// Agent updates: devices on an older agent than the server ships.
const outdated = computed(() => all.value.filter((d) => d.agent_outdated && !d.agent_manual_update))
const manual = computed(() => all.value.filter((d) => d.agent_manual_update))
const updateBusy = ref(false)
const updateNotice = ref('')
const updateError = ref('')
async function updateAll() {
  updateBusy.value = true
  updateError.value = ''
  try {
    const r = await api.updateAgents()
    updateNotice.value = r.queued
      ? `Updating ${r.queued} agent${r.queued === 1 ? '' : 's'} to ${r.version}. Offline devices update when they connect.`
      : 'Every outdated agent already has an update on its way.'
  } catch (e) {
    updateError.value = (e as Error).message
  } finally {
    updateBusy.value = false
  }
}
async function toggleAuto() {
  if (!versions.value) return
  updateError.value = ''
  try {
    const r = await api.setAutoUpdate(!versions.value.auto_update)
    versions.value.auto_update = r.auto_update
  } catch (e) {
    updateError.value = (e as Error).message
  }
}

// Managed devices are those not revoked, retired or replaced.
const managed = (d: Device) => !['revoked', 'retired', 'replaced'].includes(d.state)
const all = computed(() => devices.value.filter(managed))
const inactive = computed(() => devices.value.filter((d) => !managed(d)))

// Lifecycle filter over the managed list.
type Filter = 'all' | 'lost' | 'inactive' | 'review' | 'unassigned'
const filter = ref<Filter>('all')
const counts = computed(() => ({
  lost: all.value.filter((d) => d.state === 'lost').length,
  inactive: all.value.filter((d) => d.state === 'inactive').length,
  review: all.value.filter((d) => d.review_reason).length,
  unassigned: all.value.filter((d) => !d.user).length,
}))
const active = computed(() => {
  switch (filter.value) {
    case 'lost': return all.value.filter((d) => d.state === 'lost')
    case 'inactive': return all.value.filter((d) => d.state === 'inactive')
    case 'review': return all.value.filter((d) => d.review_reason)
    case 'unassigned': return all.value.filter((d) => !d.user)
    default: return all.value
  }
})
const online = computed(() => all.value.filter((d) => d.online).length)
const compliant = computed(
  () => all.value.filter((d) => !d.compliance?.drifted && !d.compliance?.failed && !d.compliance?.pending).length,
)
const attention = computed(() => all.value.filter((d) => d.compliance?.drifted || d.compliance?.failed).length)

function status(d: Device) {
  if (!managed(d)) return d.state
  return d.online ? 'online' : 'offline'
}

// Enrollment
const enrolling = ref(false)
const label = ref('')
const enrollment = ref<{ enrollment: string; expires_at: string } | null>(null)
const enrollError = ref('')
const copied = ref(false)

async function createToken() {
  enrollError.value = ''
  try {
    enrollment.value = await api.enrollmentToken(label.value.trim())
  } catch (e) {
    enrollError.value = (e as Error).message
  }
}
// The server URL inside the enrollment string is the one devices use,
// which may differ from the address this console is open on.
const serverURL = computed(() => {
  const e = enrollment.value?.enrollment
  if (!e?.startsWith('mdm1:')) return location.origin
  try {
    const b64 = e.slice(5).replace(/-/g, '+').replace(/_/g, '/')
    return (JSON.parse(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4))).url as string).replace(/\/$/, '')
  } catch {
    return location.origin
  }
})
const installCommand = computed(() =>
  enrollment.value ? `curl -fsSLk ${serverURL.value}/install.sh | sudo sh -s -- '${enrollment.value.enrollment}'` : '',
)

async function copy() {
  if (!enrollment.value) return
  try {
    await navigator.clipboard.writeText(installCommand.value)
    copied.value = true
    setTimeout(() => (copied.value = false), 1500)
  } catch {
    /* clipboard blocked; the text is selectable */
  }
}
function closeEnroll() {
  enrolling.value = false
  enrollment.value = null
  label.value = ''
}
</script>

<template>
  <div class="page-head">
    <h1>Devices</h1>
    <button class="primary" @click="enrolling = true">Enroll a device</button>
  </div>
  <div v-if="error" class="error">{{ error }}</div>

  <div class="tiles">
    <div class="tile"><div class="label">Managed devices</div><div class="value">{{ all.length }}</div></div>
    <div class="tile"><div class="label">Online now</div><div class="value">{{ online }}</div></div>
    <div class="tile"><div class="label">Compliant</div><div class="value" style="color: var(--ok)">{{ compliant }}</div></div>
    <div class="tile"><div class="label">Need attention</div><div class="value" :style="attention ? 'color: var(--warn)' : ''">{{ attention }}</div></div>
  </div>

  <div v-if="versions && all.length" class="card updates">
    <div>
      <h2 style="margin: 0 0 4px">Versions</h2>
      <div class="muted">
        Server <span class="mono">{{ versions.server_version }}</span> ·
        agent <span class="mono">{{ versions.agent.version || 'none' }}</span>
        <template v-if="versions.agent.version">
          ·
          <span v-if="outdated.length + manual.length" style="color: var(--warn)">{{ outdated.length + manual.length }} of {{ all.length }} devices on an older agent</span>
          <span v-else style="color: var(--ok)">every agent is up to date</span>
        </template>
      </div>
      <div v-if="manual.length" class="muted" style="margin-top: 4px; font-size: 13px">
        {{ manual.map((d) => d.hostname).join(', ') }} {{ manual.length === 1 ? 'runs an agent' : 'run agents' }} from before self-update: run the install command on {{ manual.length === 1 ? 'it' : 'them' }} once more (any enrollment string works). After that, agents update from here.
      </div>
      <div v-if="updateNotice" class="notice" style="margin: 8px 0 0">{{ updateNotice }}</div>
      <div v-if="updateError" class="error" style="margin: 8px 0 0">{{ updateError }}</div>
    </div>
    <div class="actions">
      <label class="auto" title="Agents update themselves to the server's version when they connect. A failed update is not retried automatically.">
        <input type="checkbox" :checked="versions.auto_update" @change="toggleAuto" />
        Update agents automatically
      </label>
      <button v-if="outdated.length" class="primary" :disabled="updateBusy" @click="updateAll">
        Update {{ outdated.length }} agent{{ outdated.length === 1 ? '' : 's' }} now
      </button>
    </div>
  </div>

  <div v-if="all.length" class="filters">
    <button :class="{ on: filter === 'all' }" @click="filter = 'all'">All {{ all.length }}</button>
    <button :class="{ on: filter === 'review' }" @click="filter = 'review'">Needs review {{ counts.review }}</button>
    <button :class="{ on: filter === 'lost' }" @click="filter = 'lost'">Lost {{ counts.lost }}</button>
    <button :class="{ on: filter === 'inactive' }" @click="filter = 'inactive'">Inactive {{ counts.inactive }}</button>
    <button :class="{ on: filter === 'unassigned' }" @click="filter = 'unassigned'">No user {{ counts.unassigned }}</button>
  </div>

  <div class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead>
        <tr><th></th><th>Device</th><th>OS</th><th>Arch</th><th>Declarations</th><th>Agent</th><th>Last seen</th></tr>
      </thead>
      <tbody>
        <tr v-for="d in active" :key="d.id" class="clickable" @click="router.push(`/devices/${d.id}`)">
          <td><span class="dot" :class="{ on: d.online }" :title="status(d)" /></td>
          <td><strong>{{ d.hostname }}</strong><div class="muted mono">{{ d.id }}</div><div v-if="d.user" class="muted small">{{ d.user.display_name || d.user.user_name }}</div>
            <div v-if="d.state !== 'enrolled' || d.review_reason" class="chips" style="margin-top: 3px">
              <StateBadge v-if="d.state !== 'enrolled'" :state="d.state" />
              <span v-if="d.review_reason" class="badge warn" :title="d.review_reason">needs review</span>
            </div></td>
          <td>{{ d.os_pretty_name }}</td>
          <td>{{ d.arch }}</td>
          <td>
            <div class="chips">
              <template v-for="s in states" :key="s">
                <StateBadge v-if="d.compliance?.[s]" :state="s" :count="d.compliance[s]" />
              </template>
              <span v-if="!Object.keys(d.compliance ?? {}).length" class="muted">none assigned</span>
            </div>
          </td>
          <td class="mono">
            {{ d.agent_version }}
            <span v-if="d.agent_manual_update" class="badge warn" title="Too old to update itself: rerun the install command on the device">reinstall</span>
            <span v-else-if="d.agent_outdated" class="badge warn" :title="`The server has agent ${versions?.agent.version}`">update</span>
          </td>
          <td>{{ d.online ? 'now' : ago(d.last_seen_at) }}</td>
        </tr>
        <tr v-if="!loading && !all.length"><td colspan="7" class="empty">No devices yet. Use “Enroll a device” to add the first one.</td></tr>
        <tr v-else-if="!loading && !active.length"><td colspan="7" class="empty">No devices match this filter.</td></tr>
      </tbody>
    </table>
  </div>

  <div v-if="inactive.length" class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead><tr><th>Removed devices</th><th>OS</th><th>Status</th><th>Since</th></tr></thead>
      <tbody>
        <tr v-for="d in inactive" :key="d.id" class="clickable" @click="router.push(`/devices/${d.id}`)">
          <td>{{ d.hostname }} <span class="muted mono">{{ d.id }}</span></td>
          <td>{{ d.os_pretty_name }}</td>
          <td><StateBadge :state="status(d)" /></td>
          <td>{{ d.state === 'replaced' ? 're-enrolled' : ago(d.retired_at ?? d.revoked_at) }}</td>
        </tr>
      </tbody>
    </table>
  </div>

  <div v-if="enrolling" class="modal-back" @click.self="closeEnroll">
    <div class="modal" role="dialog" aria-modal="true">
      <h2>Enroll a device</h2>
      <div v-if="enrollError" class="error">{{ enrollError }}</div>
      <template v-if="!enrollment">
        <p class="muted" style="margin-top: 0">This makes a single-use enrollment string that expires in 24 hours.</p>
        <div class="field">
          <label for="lbl">Label (optional)</label>
          <input id="lbl" v-model="label" placeholder="e.g. pi-kitchen" @keyup.enter="createToken" />
        </div>
        <div class="foot"><button @click="closeEnroll">Cancel</button><button class="primary" @click="createToken">Create enrollment string</button></div>
      </template>
      <template v-else>
        <p style="margin-top: 0">On the device (Ubuntu, Debian, Raspberry Pi OS or Fedora), run:</p>
        <pre class="mono card" style="white-space: pre-wrap; word-break: break-all; margin: 0">{{ installCommand }}</pre>
        <p class="muted" style="margin-bottom: 0">It checks the server against the fingerprint in the string, installs the agent package, enrolls and starts it. If the agent is already installed: <code>sudo mdm-agent enroll '…'</code> and <code>sudo systemctl enable --now mdm-agent</code>.</p>
        <p class="muted">Expires {{ new Date(enrollment.expires_at).toLocaleString() }}. The device appears here as soon as it connects.</p>
        <div class="foot"><button @click="copy">{{ copied ? 'Copied' : 'Copy command' }}</button><button class="primary" @click="closeEnroll">Done</button></div>
      </template>
    </div>
  </div>
</template>

<style scoped>
.updates { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
.updates .actions { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
.filters { display: flex; gap: 6px; flex-wrap: wrap; margin: 0 0 10px; }
.filters button.on { background: var(--accent); color: var(--accent-text); border-color: transparent; }
.auto { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; white-space: nowrap; }
</style>
