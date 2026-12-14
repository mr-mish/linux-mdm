<script setup lang="ts">
import { computed, ref } from 'vue'
import { api, type Attribute, type AuditEntry, type Command, type DeviceStatus, type Ownership, type PolicyRun, type User } from '../api'
import { canEdit } from '../session'
import { usePoll } from '../poll'
import { ago, show, when } from '../format'
import StateBadge from '../components/StateBadge.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import RunLog from '../components/RunLog.vue'
import TimelineCard from '../components/TimelineCard.vue'
import { useRouter } from 'vue-router'
import { ownershipNames } from '../lifecycle'
import { frequencyNames, triggerList } from '../policy'

const props = defineProps<{ id: string }>()
const status = ref<DeviceStatus | null>(null)
const commands = ref<Command[]>([])
const attributes = ref<Attribute[]>([])
const runs = ref<PolicyRun[]>([])
const timeline = ref<AuditEntry[]>([])
const router = useRouter()

let polls = 0
const { error } = usePoll(async () => {
  const [s, c, a, r] = await Promise.all([api.deviceStatus(props.id), api.commands(props.id), api.attributes(), api.deviceRuns(props.id, 25)])
  status.value = s
  commands.value = c
  attributes.value = a
  runs.value = r
  // The history changes less often; read it every fifth poll.
  if (polls++ % 5 === 0) timeline.value = (await api.deviceTimeline(props.id)).events
}, 2000)
async function refresh() {
  const [s, c, t] = await Promise.all([api.deviceStatus(props.id), api.commands(props.id), api.deviceTimeline(props.id)])
  status.value = s
  commands.value = c
  timeline.value = t.events
}

// Ownership and asset tag.
const editingDetails = ref(false)
const ownership = ref<Ownership>('company')
const assetTag = ref('')
function startDetails() {
  ownership.value = d.value?.ownership ?? 'company'
  assetTag.value = d.value?.asset_tag ?? ''
  editingDetails.value = true
}
async function saveDetails() {
  busy.value = true
  actionError.value = ''
  try {
    await api.setDeviceDetails(props.id, { ownership: ownership.value, asset_tag: assetTag.value })
    editingDetails.value = false
    await refresh()
  } catch (e) {
    actionError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

// Lost mode: the screen stays locked and shows a message until "Found".
const losing = ref(false)
const lostMessage = ref('')
const lostPhone = ref('')
async function startLost() {
  lostMessage.value = ''
  lostPhone.value = ''
  try {
    const l = await api.lifecycle()
    lostMessage.value = l.lost_message
    lostPhone.value = l.lost_phone
  } catch {
    /* defaults stay empty: the server fills them */
  }
  losing.value = true
}
async function lost() {
  busy.value = true
  actionError.value = ''
  try {
    await api.action(props.id, 'lost_mode', { message: lostMessage.value.trim(), phone: lostPhone.value.trim() })
    losing.value = false
    await refresh()
  } catch (e) {
    actionError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

async function reviewDone() {
  actionError.value = ''
  try {
    await api.clearReview(props.id)
    await refresh()
  } catch (e) {
    actionError.value = (e as Error).message
  }
}

async function assignSuggested() {
  const u = d.value?.suggested_user
  if (!u) return
  busy.value = true
  actionError.value = ''
  try {
    await api.setDeviceUser(props.id, u.id)
    await refresh()
  } catch (e) {
    actionError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

// Flushing one policy on this device lets it run here again.
const flushing = ref<string | null>(null)
const policyNotice = ref('')
async function flush() {
  if (!flushing.value) return
  busy.value = true
  try {
    await api.flushPolicy(flushing.value, props.id)
    policyNotice.value = `Flushed ${flushing.value}. It runs again here at its next trigger.`
    runs.value = await api.deviceRuns(props.id, 25)
  } catch (e) {
    actionError.value = (e as Error).message
  } finally {
    busy.value = false
    flushing.value = null
  }
}

// Extension attributes: values come from status items "ea.NAME".
const attrValue = (name: string) => {
  const v = status.value?.items.find((i) => i.key === `ea.${name}`)?.value
  return v === undefined || v === null ? '' : String(v)
}
const editing = ref<string | null>(null)
const draft = ref('')
const attrError = ref('')
function edit(a: Attribute) {
  editing.value = a.name
  draft.value = attrValue(a.name)
  attrError.value = ''
}
async function saveAttr(name: string) {
  attrError.value = ''
  try {
    await api.setAttributeValue(props.id, name, draft.value)
    status.value = await api.deviceStatus(props.id)
    editing.value = null
  } catch (e) {
    attrError.value = (e as Error).message
  }
}
const attrUpdated = (name: string) => status.value?.items.find((i) => i.key === `ea.${name}`)?.updated_at

// The device's user (owner). Smart groups can use their fields (user.*).
const users = ref<User[]>([])
const assigning = ref(false)
const assignTo = ref('')
async function startAssign() {
  try {
    users.value = (await api.users()).filter((u) => u.state !== 'deprovisioned')
    assignTo.value = status.value?.device.user?.id ?? ''
    assigning.value = true
  } catch (e) {
    actionError.value = (e as Error).message
  }
}
async function assign() {
  busy.value = true
  try {
    await api.setDeviceUser(props.id, assignTo.value)
    assigning.value = false
    await refresh()
  } catch (e) {
    actionError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

const d = computed(() => status.value?.device)
const removed = computed(() => !!d.value && ['revoked', 'retired', 'replaced'].includes(d.value.state))
const items = computed(() =>
  [...(status.value?.items ?? [])].filter((i) => !i.key.startsWith('ea.')).sort((a, b) => a.key.localeCompare(b.key)),
)
const openCommand = computed(() => commands.value.find((c) => c.state === 'pending' || c.state === 'sent'))

type Action = Command['action'] | 'revoke' | 'delete'
const confirming = ref<Action | null>(null)
const busy = ref(false)
const actionError = ref('')

const copy: Record<Action, { title: string; button: string; body: string; danger?: boolean }> = {
  lock: { title: 'Lock this device?', button: 'Lock now', body: 'Every desktop session on the device locks right away. Users unlock with their own password.' },
  reenroll: { title: 'Re-enroll this device?', body: 'The device makes a new key and gets a new certificate. Its current certificate stops working once that is done.', button: 'Re-enroll' },
  retire: { title: 'Retire this device?', danger: true, body: 'The agent removes the configuration it manages (screen lock settings, SSH drop-in), deletes its enrollment and stops. The device leaves the fleet and would have to enroll again. Firewall and package changes are left as they are.', button: 'Retire device' },
  update_agent: { title: 'Update the agent?', body: 'The device downloads the newest agent package from this server, checks it and installs it. The agent restarts and reconnects within a minute; its settings and enrollment stay.', button: 'Update agent' },
  revoke: { title: 'Revoke this device?', danger: true, body: 'The device can no longer connect. Its configuration stays on the device. Use this for a compromised device; for a lost one, Lost mode keeps it managed.', button: 'Revoke' },
  lost_mode: { title: 'Lost mode', button: 'Turn on', body: '' },
  clear_lost_mode: { title: 'Mark this device as found?', body: 'Lost mode ends: the device stops re-locking its screen and users can log in again.', button: 'Found' },
  delete: { title: 'Delete this device record?', danger: true, body: 'The record leaves the console. Its history stays in the audit log, and a later enrollment of the same machine starts a new record.', button: 'Delete record' },
}

async function run() {
  if (!confirming.value) return
  busy.value = true
  actionError.value = ''
  try {
    if (confirming.value === 'delete') {
      await api.deleteDevice(props.id)
      router.push('/devices')
      return
    }
    if (confirming.value === 'revoke') await api.revoke(props.id)
    else await api.action(props.id, confirming.value)
    await refresh()
  } catch (e) {
    actionError.value = (e as Error).message
  } finally {
    busy.value = false
    confirming.value = null
  }
}

const actionNames: Record<string, string> = {
  lock: 'Lock', reenroll: 'Re-enroll', retire: 'Retire', update_agent: 'Agent update',
  lost_mode: 'Lost mode', clear_lost_mode: 'Lost mode off',
}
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
        <StateBadge v-if="d && d.state !== 'enrolled'" :state="d.state" />
      </h1>
    </div>
    <div v-if="d && removed && canEdit" class="actions">
      <button class="danger" @click="confirming = 'delete'">Delete record</button>
    </div>
    <div v-if="d && !removed" class="actions">
      <button v-if="d.agent_outdated && !d.agent_manual_update" :disabled="!!openCommand" @click="confirming = 'update_agent'">Update agent</button>
      <button :disabled="!!openCommand" @click="confirming = 'lock'">Lock</button>
      <button v-if="d.state === 'lost' || d.lost_at" @click="confirming = 'clear_lost_mode'">Found</button>
      <button v-else class="danger" @click="startLost">Lost mode</button>
      <button :disabled="!!openCommand" @click="confirming = 'reenroll'">Re-enroll</button>
      <button class="danger" :disabled="!!openCommand" @click="confirming = 'retire'">Retire</button>
      <button class="danger" @click="confirming = 'revoke'">Revoke</button>
    </div>
  </div>
  <div v-if="error" class="error">{{ error }}</div>
  <div v-if="actionError" class="error">{{ actionError }}</div>
  <div v-if="d?.replaced_by" class="notice">
    This machine enrolled again as a new record.
    <RouterLink :to="`/devices/${d.replaced_by}`">Open the current record</RouterLink>.
  </div>
  <div v-if="d?.lost_at" class="error">
    <strong>Lost mode</strong> since {{ when(d.lost_at) }}. The screen stays locked and shows:
    “{{ d.lost_message }}”<template v-if="d.lost_phone"> · {{ d.lost_phone }}</template>
  </div>
  <div v-if="d?.review_reason" class="notice review">
    <span><strong>Needs review:</strong> {{ d.review_reason }}</span>
    <button v-if="canEdit" @click="reviewDone">Review done</button>
  </div>
  <div v-if="openCommand" class="notice">
    {{ actionNames[openCommand.action] }} is {{ openCommand.state === 'sent' ? 'running on the device' : 'waiting for the device to connect' }}…
  </div>

  <template v-if="d">
    <div class="grid-2">
      <div class="card">
        <h2>Device</h2>
        <dl class="facts">
          <dt>Status</dt><dd>{{ d.online ? 'Online' : `Offline, last seen ${ago(d.last_seen_at)}` }}</dd>
          <dt>User</dt>
          <dd>
            <template v-if="!assigning">
              <RouterLink v-if="d.user" :to="`/users/${d.user.id}`">{{ d.user.display_name || d.user.user_name }}</RouterLink>
              <span v-else class="muted">Not assigned</span>
              <StateBadge v-if="d.user && d.user.state && d.user.state !== 'active'" :state="d.user.state" style="margin-left: 6px" />
              <button v-if="canEdit && !removed" class="link-button" style="margin-left: 8px; padding: 0" @click="startAssign">{{ d.user ? 'Change' : 'Assign' }}</button>
            </template>
            <span v-else class="row" style="margin: 0">
              <select v-model="assignTo" aria-label="Assign to user">
                <option value="">Nobody</option>
                <option v-for="u in users" :key="u.id" :value="u.id">{{ u.user_name }}{{ u.display_name ? ` (${u.display_name})` : '' }}</option>
              </select>
              <button class="primary" :disabled="busy" @click="assign">Save</button>
              <button @click="assigning = false">Cancel</button>
            </span>
          </dd>
          <template v-if="d.last_user">
            <dt>Last login</dt>
            <dd>
              <span class="mono">{{ d.last_user }}</span>
              <template v-if="d.suggested_user && d.suggested_user.id !== d.user?.id">
                <span class="muted"> · matches {{ d.suggested_user.display_name || d.suggested_user.user_name }}</span>
                <button v-if="canEdit && !removed" class="link-button" style="margin-left: 8px; padding: 0" :disabled="busy" @click="assignSuggested">Assign</button>
              </template>
            </dd>
          </template>
          <dt>Ownership</dt>
          <dd>
            <template v-if="!editingDetails">
              {{ ownershipNames[d.ownership] ?? d.ownership }}<template v-if="d.asset_tag"> · asset tag <span class="mono">{{ d.asset_tag }}</span></template>
              <button v-if="canEdit && !removed" class="link-button" style="margin-left: 8px; padding: 0" @click="startDetails">Edit</button>
            </template>
            <form v-else class="row" style="margin: 0" @submit.prevent="saveDetails">
              <select v-model="ownership" aria-label="Ownership">
                <option v-for="(n, k) in ownershipNames" :key="k" :value="k">{{ n }}</option>
              </select>
              <input v-model="assetTag" placeholder="Asset tag" aria-label="Asset tag" style="width: 9em" />
              <button class="primary" :disabled="busy">Save</button>
              <button type="button" @click="editingDetails = false">Cancel</button>
            </form>
          </dd>
          <dt>Serial</dt><dd class="mono">{{ d.serial || '—' }}</dd>
          <dt>OS</dt><dd>{{ d.os_pretty_name }}</dd>
          <dt>Kernel</dt><dd class="mono">{{ d.kernel || '—' }}</dd>
          <dt>Architecture</dt><dd>{{ d.arch }}</dd>
          <dt>Agent</dt><dd class="mono">{{ d.agent_version }} <span v-if="d.agent_manual_update" class="badge warn" title="This agent is too old to update itself. Run the install command on the device once more; any enrollment string from this server works.">reinstall to update</span><span v-else-if="d.agent_outdated" class="badge warn">update available</span></dd>
          <dt>Connection</dt>
          <dd>
            <template v-if="d.crypto?.seen_at">
              <span class="mono">{{ d.crypto.tls_version }} · {{ d.crypto.tls_group || 'unknown group' }} · {{ d.crypto.tls_cipher }}</span>
              <span v-if="d.crypto.post_quantum" class="badge ok" title="The key exchange uses ML-KEM, which resists a quantum attacker.">post-quantum</span>
              <span v-else class="badge warn" title="The key exchange is classical only. Update the agent.">classical</span>
            </template>
            <template v-else>Not recorded yet; shows after the next connection</template>
          </dd>
          <dt>Crypto module</dt>
          <dd>
            <template v-if="d.crypto?.fips_module">
              <span class="mono">Go Cryptographic Module {{ d.crypto.fips_module }}</span>
              <span v-if="d.crypto.fips_mode" class="badge ok">FIPS 140-3 mode</span>
              <span v-else class="badge warn">FIPS mode off</span>
            </template>
            <template v-else>Not reported (agent before 0.12.0)</template>
          </dd>
          <dt>Profile signing</dt>
          <dd>
            <template v-if="d.crypto?.pq_root_key_id">
              <span class="mono">Ed25519 + ML-DSA-87 (root {{ d.crypto.pq_root_key_id }})</span>
              <span class="badge ok" title="The agent requires a valid ML-DSA-87 signature on every profile and command.">post-quantum</span>
            </template>
            <template v-else-if="d.crypto?.seen_at">
              <span class="mono">Ed25519 only</span>
              <span class="badge warn" title="The agent pins the ML-DSA-87 root from the next profile it receives, once the server has one (mdmctl keys pq-init) and the agent is 0.14.0 or newer.">classical</span>
            </template>
            <template v-else>Not recorded yet</template>
          </dd>
          <dt>Certificates</dt>
          <dd>
            <template v-if="d.crypto?.cert_algorithm">
              <span class="mono">device {{ d.crypto.cert_algorithm }}<template v-if="d.crypto.server_cert_algorithm"> · server {{ d.crypto.server_cert_algorithm }}</template></span>
              <span v-if="d.crypto.cert_algorithm.startsWith('ML-DSA') && (!d.crypto.server_cert_algorithm || d.crypto.server_cert_algorithm.startsWith('ML-DSA'))" class="badge ok" title="The mutual TLS authentication uses ML-DSA-87 signatures.">post-quantum</span>
              <span v-else class="badge warn" title="Agents from 0.15.0 move to ML-DSA-87 certificates on their own, without re-enrolling.">classical</span>
            </template>
            <template v-else>Not recorded yet</template>
          </dd>
          <dt>Device ID</dt><dd class="mono">{{ d.id }}</dd>
          <dt>Certificate</dt><dd class="mono">{{ d.cert_serial }}</dd>
          <dt>Enrolled</dt><dd>{{ when(d.enrolled_at) }}</dd>
          <dt>Groups</dt>
          <dd>
            <span v-if="status?.groups?.length" class="chips">
              <RouterLink v-for="g in status.groups" :key="g" :to="`/groups/edit/${encodeURIComponent(g)}`" class="chip">{{ g }}</RouterLink>
            </span>
            <span v-else class="muted">None</span>
          </dd>
        </dl>
      </div>
      <div class="card">
        <h2>Remote actions</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Action</th><th>State</th><th>When</th></tr></thead>
            <tbody>
              <tr v-for="c in commands.slice(0, 8)" :key="c.id">
                <td>{{ actionNames[c.action] }}<span v-if="c.version" class="mono"> to {{ c.version }}</span><div v-if="c.detail" class="muted" style="font-size: 12.5px">{{ c.detail }}</div></td>
                <td><StateBadge :state="c.state" /></td>
                <td>{{ ago(c.updated_at) }}</td>
              </tr>
              <tr v-if="!commands.length"><td colspan="3" class="empty">No actions yet.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <TimelineCard :events="timeline" />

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

    <div v-if="attributes.length" class="card table-wrap">
      <h2>Extension attributes</h2>
      <div v-if="attrError" class="error">{{ attrError }}</div>
      <table>
        <thead><tr><th>Attribute</th><th>Value</th><th>Updated</th><th /></tr></thead>
        <tbody>
          <tr v-for="a in attributes" :key="a.name">
            <td><strong>{{ a.name }}</strong><div class="muted small">{{ a.input_type === 'script' ? 'Reported by script' : 'Set by an admin' }}{{ a.enabled ? '' : ' · disabled' }}</div></td>
            <td style="overflow-wrap: anywhere">
              <form v-if="editing === a.name" class="row" style="margin: 0" @submit.prevent="saveAttr(a.name)">
                <select v-if="a.input_type === 'popup'" v-model="draft" :aria-label="a.name">
                  <option value="">(no value)</option>
                  <option v-for="c in a.choices" :key="c" :value="c">{{ c }}</option>
                </select>
                <input v-else v-model="draft" :aria-label="a.name" />
                <button class="primary">Save</button>
                <button type="button" @click="editing = null">Cancel</button>
              </form>
              <template v-else>{{ attrValue(a.name) || '—' }}</template>
            </td>
            <td class="muted">{{ attrUpdated(a.name) ? ago(attrUpdated(a.name)) : '' }}</td>
            <td><button v-if="a.input_type !== 'script' && editing !== a.name && !removed" type="button" @click="edit(a)">Edit</button></td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="card table-wrap">
      <h2>Policies</h2>
      <div v-if="policyNotice" class="notice">{{ policyNotice }}</div>
      <table>
        <thead><tr><th>Policy</th><th>Triggers</th><th>Frequency</th><th>Last run</th><th /></tr></thead>
        <tbody>
          <tr v-for="p in status?.policies ?? []" :key="p.name">
            <td><RouterLink :to="`/policies/edit/${encodeURIComponent(p.name)}`"><strong>{{ p.name }}</strong></RouterLink> <span class="muted small">v{{ p.version }}</span></td>
            <td>{{ triggerList(p.triggers, p.custom_event) }}</td>
            <td>{{ frequencyNames[p.frequency] ?? p.frequency }}</td>
            <td>
              <template v-if="p.last_run"><StateBadge :state="p.last_run.status" /> <span class="muted small">{{ ago(p.last_run.finished_at) }}</span></template>
              <span v-else class="muted">Not run yet</span>
            </td>
            <td style="text-align: right"><button v-if="p.last_run && !removed" type="button" class="ghost" @click="flushing = p.name">Flush</button></td>
          </tr>
          <tr v-if="!status?.policies?.length"><td colspan="5" class="empty">No policies are scoped to this device.</td></tr>
        </tbody>
      </table>
      <h3 class="small muted" style="margin: 18px 0 6px; text-transform: uppercase; letter-spacing: 0.03em">Run history</h3>
      <RunLog :runs="runs" show-policy />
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

  <ConfirmDialog v-if="flushing" :title="`Flush ${flushing} on this device?`" confirm-label="Flush" :busy="busy" @confirm="flush" @cancel="flushing = null">
    <p style="margin: 0">The device forgets it ran this policy, so a policy that runs once runs again at its next trigger. Its run history here is cleared.</p>
  </ConfirmDialog>
  <ConfirmDialog v-if="losing" title="Put this device in Lost mode?" confirm-label="Turn on Lost mode" danger :busy="busy" @confirm="lost" @cancel="losing = false">
    <p style="margin-top: 0">Every desktop session locks and keeps re-locking, the message below shows on screen, and new logins are refused until you mark the device as found. The device stays managed and keeps reporting.</p>
    <div class="field">
      <label for="lostmsg">Message on screen</label>
      <textarea id="lostmsg" v-model="lostMessage" rows="2" />
    </div>
    <div class="field">
      <label for="lostphone">Phone number (optional)</label>
      <input id="lostphone" v-model="lostPhone" />
    </div>
  </ConfirmDialog>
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

<style scoped>
.review { display: flex; justify-content: space-between; align-items: center; gap: 12px; color: var(--warn); background: var(--warn-bg); }
</style>
