<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Device } from '../api'
import { usePoll } from '../poll'
import { ago, states } from '../format'
import StateBadge from '../components/StateBadge.vue'

const router = useRouter()
const devices = ref<Device[]>([])
const { error, loading } = usePoll(async () => {
  devices.value = await api.devices()
})

const active = computed(() => devices.value.filter((d) => !d.revoked_at))
const inactive = computed(() => devices.value.filter((d) => d.revoked_at))
const online = computed(() => active.value.filter((d) => d.online).length)
const compliant = computed(
  () => active.value.filter((d) => !d.compliance?.drifted && !d.compliance?.failed && !d.compliance?.pending).length,
)
const attention = computed(() => active.value.filter((d) => d.compliance?.drifted || d.compliance?.failed).length)

function status(d: Device) {
  if (d.retired_at) return 'retired'
  if (d.revoked_at) return 'revoked'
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
    <div class="tile"><div class="label">Managed devices</div><div class="value">{{ active.length }}</div></div>
    <div class="tile"><div class="label">Online now</div><div class="value">{{ online }}</div></div>
    <div class="tile"><div class="label">Compliant</div><div class="value" style="color: var(--ok)">{{ compliant }}</div></div>
    <div class="tile"><div class="label">Need attention</div><div class="value" :style="attention ? 'color: var(--warn)' : ''">{{ attention }}</div></div>
  </div>

  <div class="card table-wrap" style="padding: 4px 6px">
    <table>
      <thead>
        <tr><th></th><th>Device</th><th>OS</th><th>Arch</th><th>Declarations</th><th>Agent</th><th>Last seen</th></tr>
      </thead>
      <tbody>
        <tr v-for="d in active" :key="d.id" class="clickable" @click="router.push(`/devices/${d.id}`)">
          <td><span class="dot" :class="{ on: d.online }" :title="status(d)" /></td>
          <td><strong>{{ d.hostname }}</strong><div class="muted mono">{{ d.id }}</div></td>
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
          <td class="mono">{{ d.agent_version }}</td>
          <td>{{ d.online ? 'now' : ago(d.last_seen_at) }}</td>
        </tr>
        <tr v-if="!loading && !active.length"><td colspan="7" class="empty">No devices yet. Use “Enroll a device” to add the first one.</td></tr>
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
          <td>{{ ago(d.retired_at ?? d.revoked_at) }}</td>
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
