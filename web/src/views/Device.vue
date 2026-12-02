<script setup lang="ts">
import { computed, ref } from 'vue'
import { api, type Command, type DeviceStatus } from '../api'
import { usePoll } from '../poll'
import { ago, show, when } from '../format'
import StateBadge from '../components/StateBadge.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const props = defineProps<{ id: string }>()
const status = ref<DeviceStatus | null>(null)
const commands = ref<Command[]>([])

const { error } = usePoll(async () => {
  const [s, c] = await Promise.all([api.deviceStatus(props.id), api.commands(props.id)])
  status.value = s
  commands.value = c
}, 2000)

const d = computed(() => status.value?.device)
const removed = computed(() => !!d.value?.revoked_at)
const items = computed(() =>
  [...(status.value?.items ?? [])].sort((a, b) => a.key.localeCompare(b.key)),
)
const openCommand = computed(() => commands.value.find((c) => c.state === 'pending' || c.state === 'sent'))

type Action = Command['action'] | 'revoke'
const confirming = ref<Action | null>(null)
const busy = ref(false)
const actionError = ref('')

const copy: Record<Action, { title: string; button: string; body: string; danger?: boolean }> = {
  lock: { title: 'Lock this device?', button: 'Lock now', body: 'Every desktop session on the device locks right away. Users unlock with their own password.' },
  reenroll: { title: 'Re-enroll this device?', body: 'The device makes a new key and gets a new certificate. Its current certificate stops working once that is done.', button: 'Re-enroll' },
  retire: { title: 'Retire this device?', danger: true, body: 'The agent removes the configuration it manages (screen lock settings, SSH drop-in), deletes its enrollment and stops. The device leaves the fleet and would have to enroll again. Firewall and package changes are left as they are.', button: 'Retire device' },
  revoke: { title: 'Revoke this device?', danger: true, body: 'The device can no longer connect. Its configuration stays on the device. Use this for a lost or compromised device.', button: 'Revoke' },
}

async function run() {
  if (!confirming.value) return
  busy.value = true
  actionError.value = ''
  try {
    if (confirming.value === 'revoke') await api.revoke(props.id)
    else await api.action(props.id, confirming.value)
    commands.value = await api.commands(props.id)
  } catch (e) {
    actionError.value = (e as Error).message
  } finally {
    busy.value = false
    confirming.value = null
  }
}

const actionNames: Record<string, string> = { lock: 'Lock', reenroll: 'Re-enroll', retire: 'Retire' }
import { domainTitle, useCatalog } from '../catalog'
useCatalog()
</script>

<template>
  <div class="page-head">
    <div>
      <RouterLink to="/devices" class="muted">← Devices</RouterLink>
      <h1 style="margin-top: 6px; display: flex; align-items: center; gap: 10px">
        <span v-if="d" class="dot" :class="{ on: d.online }" />
        {{ d?.hostname ?? id }}
        <StateBadge v-if="d?.retired_at" state="retired" />
        <StateBadge v-else-if="d?.revoked_at" state="revoked" />
      </h1>
    </div>
    <div v-if="d && !removed" class="actions">
      <button :disabled="!!openCommand" @click="confirming = 'lock'">Lock</button>
      <button :disabled="!!openCommand" @click="confirming = 'reenroll'">Re-enroll</button>
      <button class="danger" :disabled="!!openCommand" @click="confirming = 'retire'">Retire</button>
      <button class="danger" @click="confirming = 'revoke'">Revoke</button>
    </div>
  </div>
  <div v-if="error" class="error">{{ error }}</div>
  <div v-if="actionError" class="error">{{ actionError }}</div>
  <div v-if="openCommand" class="notice">
    {{ actionNames[openCommand.action] }} is {{ openCommand.state === 'sent' ? 'running on the device' : 'waiting for the device to connect' }}…
  </div>

  <template v-if="d">
    <div class="grid-2">
      <div class="card">
        <h2>Device</h2>
        <dl class="facts">
          <dt>Status</dt><dd>{{ d.online ? 'Online' : `Offline, last seen ${ago(d.last_seen_at)}` }}</dd>
          <dt>OS</dt><dd>{{ d.os_pretty_name }}</dd>
          <dt>Kernel</dt><dd class="mono">{{ d.kernel || '—' }}</dd>
          <dt>Architecture</dt><dd>{{ d.arch }}</dd>
          <dt>Agent</dt><dd class="mono">{{ d.agent_version }}</dd>
          <dt>Device ID</dt><dd class="mono">{{ d.id }}</dd>
          <dt>Certificate</dt><dd class="mono">{{ d.cert_serial }}</dd>
          <dt>Enrolled</dt><dd>{{ when(d.enrolled_at) }}</dd>
        </dl>
      </div>
      <div class="card">
        <h2>Remote actions</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Action</th><th>State</th><th>When</th></tr></thead>
            <tbody>
              <tr v-for="c in commands.slice(0, 8)" :key="c.id">
                <td>{{ actionNames[c.action] }}<div v-if="c.detail" class="muted" style="font-size: 12.5px">{{ c.detail }}</div></td>
                <td><StateBadge :state="c.state" /></td>
                <td>{{ ago(c.updated_at) }}</td>
              </tr>
              <tr v-if="!commands.length"><td colspan="3" class="empty">No actions yet.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card table-wrap">
      <h2>Declarations</h2>
      <table>
        <thead><tr><th>Domain</th><th>Profile</th><th>Mode</th><th>Version</th><th>State</th><th>Detail</th></tr></thead>
        <tbody>
          <tr v-for="x in status?.declarations" :key="x.identifier">
            <td><strong>{{ domainTitle(x.domain) }}</strong><div class="muted mono">{{ x.domain }} · {{ x.profile }}</div></td>
            <td>{{ x.profile }}</td>
            <td>{{ x.enforcement }}</td>
            <td>v{{ x.version }}<span v-if="x.reported_version && x.reported_version !== x.version" class="muted"> (device on v{{ x.reported_version }})</span></td>
            <td><StateBadge :state="x.state" /></td>
            <td class="muted">{{ x.reason }}</td>
          </tr>
          <tr v-if="!status?.declarations.length"><td colspan="6" class="empty">No profiles are assigned to this device.</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card table-wrap">
      <h2>Inventory</h2>
      <table>
        <thead><tr><th>Item</th><th>Value</th><th>Updated</th></tr></thead>
        <tbody>
          <tr v-for="i in items" :key="i.key">
            <td class="mono">{{ i.key }}</td>
            <td style="overflow-wrap: anywhere">{{ show(i.value) }}</td>
            <td class="muted">{{ ago(i.updated_at) }}</td>
          </tr>
          <tr v-if="!items.length"><td colspan="3" class="empty">Nothing reported yet.</td></tr>
        </tbody>
      </table>
    </div>
  </template>

  <ConfirmDialog
    v-if="confirming"
    :title="copy[confirming].title"
    :confirm-label="copy[confirming].button"
    :danger="copy[confirming].danger"
    :busy="busy"
    @confirm="run"
    @cancel="confirming = null"
  >
    <p style="margin: 0">{{ copy[confirming].body }}</p>
  </ConfirmDialog>
</template>
