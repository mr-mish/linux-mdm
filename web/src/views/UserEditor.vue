<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type AuditEntry, type Device, type Invite, type Role, type User } from '../api'
import { setFlash, setFlashInvite, takeFlash, takeFlashInvite } from '../flash'
import { isAdmin, principal, roleHelp, roleNames } from '../session'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import StateBadge from '../components/StateBadge.vue'
import TimelineCard from '../components/TimelineCard.vue'
import { offboardingNames } from '../lifecycle'
import { when } from '../format'

const props = defineProps<{ id?: string }>()
const router = useRouter()

const isNew = !props.id
const user = ref<User | null>(null)
const form = ref({
  user_name: '',
  given_name: '',
  family_name: '',
  display_name: '',
  email: '',
  department: '',
  title: '',
  active: true,
  role: '' as Role,
  password: '',
  invite: false,
})
const devices = ref<Device[]>([])
const error = ref('')
const notice = ref(takeFlash())
const busy = ref(false)
const loading = ref(!isNew)
const timeline = ref<AuditEntry[]>([])
const offboarding = ref('')
// An invite link is shown once, right after it is made.
const invite = ref<Invite | null>(null)

const fromOkta = computed(() => user.value?.source === 'scim')
const readOnly = computed(() => !isAdmin.value || fromOkta.value)
const self = computed(() => !!user.value && principal.value?.user_id === user.value.id)

async function load() {
  if (!props.id) return
  const [u, d, t, l] = await Promise.all([api.user(props.id), api.devices(), api.userTimeline(props.id), api.lifecycle()])
  user.value = u
  devices.value = d.filter((x) => x.user?.id === u.id)
  form.value = { ...form.value, ...u, password: '', invite: false }
  timeline.value = t.events
  offboarding.value = l.offboarding
}
onMounted(async () => {
  try {
    invite.value = takeFlashInvite()
    await load()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
})

async function save() {
  error.value = ''
  notice.value = ''
  busy.value = true
  try {
    const body = { ...form.value, user_name: form.value.user_name.trim() }
    if (isNew) {
      const u = await api.createUser(body)
      setFlash(`Added ${u.user_name}.`)
      setFlashInvite(u.invite ?? null)
      router.replace(`/users/${encodeURIComponent(u.id)}`)
      return
    }
    delete (body as { password?: string }).password
    delete (body as { invite?: boolean }).invite
    user.value = await api.updateUser(props.id!, body)
    notice.value = 'Saved.'
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

// Password: an admin sets one; the user changes it themselves on their account page.
const newPassword = ref('')
const pwNotice = ref('')
async function setPassword(clear = false) {
  error.value = ''
  pwNotice.value = ''
  busy.value = true
  try {
    await api.setUserPassword(props.id!, clear ? '' : newPassword.value)
    newPassword.value = ''
    pwNotice.value = clear ? 'Password removed. They can no longer sign in with one.' : 'Password set. Their other sessions were signed out.'
    await load()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

// Lifecycle: invite, suspend, activate, deprovision.
type Change = 'suspend' | 'activate' | 'deprovision'
const changing = ref<Change | null>(null)
const changeCopy: Record<Change, { title: string; button: string; danger?: boolean }> = {
  suspend: { title: 'Suspend this user?', button: 'Suspend', danger: true },
  activate: { title: 'Activate this user?', button: 'Activate' },
  deprovision: { title: 'Deprovision this user?', button: 'Deprovision', danger: true },
}
async function change() {
  if (!changing.value) return
  error.value = ''
  notice.value = ''
  busy.value = true
  try {
    const c = changing.value
    if (c === 'suspend') await api.suspendUser(props.id!)
    else if (c === 'activate') await api.activateUser(props.id!)
    else await api.deprovisionUser(props.id!)
    await load()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
    changing.value = null
  }
}
async function makeInvite() {
  error.value = ''
  busy.value = true
  try {
    invite.value = await api.inviteUser(props.id!)
    await load()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}
const copied = ref(false)
async function copyInvite() {
  if (!invite.value) return
  try {
    await navigator.clipboard.writeText(invite.value.url)
    copied.value = true
    setTimeout(() => (copied.value = false), 1500)
  } catch {
    /* the link is selectable */
  }
}
const stateHelp: Record<string, string> = {
  invited: 'Has an invite link and has not set a password yet.',
  active: 'Can sign in (with a role and password) and own devices.',
  suspended: 'Cannot sign in; keeps their devices. Use for leave or an investigation.',
  deprovisioned: 'Left the organization. Cannot sign in, cannot be given devices; the offboarding rule ran on their devices.',
}

const deleting = ref(false)
async function remove() {
  busy.value = true
  try {
    await api.deleteUser(props.id!)
    router.push('/users')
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
      <RouterLink to="/users" class="muted">← Users</RouterLink>
      <h1 style="margin-top: 4px">{{ isNew ? 'New user' : user?.user_name }}</h1>
    </div>
    <div v-if="isAdmin" class="actions">
      <button class="primary" :disabled="busy || loading || !form.user_name.trim()" @click="save">{{ busy ? 'Saving…' : 'Save' }}</button>
    </div>
  </div>
  <div v-if="error" class="error" role="alert">{{ error }}</div>
  <div v-if="notice" class="notice">{{ notice }}</div>

  <div v-if="loading" class="card empty">Loading…</div>
  <template v-else>
    <div v-if="fromOkta" class="notice">This user comes from Okta, which keeps their profile up to date. You can set their console role and password here.</div>
    <div class="card">
      <h2>Profile</h2>
      <div class="fields">
        <div class="field">
          <label for="un">User name</label>
          <input id="un" v-model="form.user_name" :disabled="readOnly" autocomplete="off" placeholder="e.g. jane@example.com" />
          <p class="help">What they sign in with. Usually their email address.</p>
        </div>
        <div class="field"><label for="em">Email</label><input id="em" v-model="form.email" :disabled="readOnly" type="email" autocomplete="off" /></div>
        <div class="field"><label for="gn">First name</label><input id="gn" v-model="form.given_name" :disabled="readOnly" autocomplete="off" /></div>
        <div class="field"><label for="fn">Last name</label><input id="fn" v-model="form.family_name" :disabled="readOnly" autocomplete="off" /></div>
        <div class="field"><label for="dp">Department</label><input id="dp" v-model="form.department" :disabled="readOnly" autocomplete="off" /></div>
        <div class="field"><label for="ti">Title</label><input id="ti" v-model="form.title" :disabled="readOnly" autocomplete="off" /></div>
      </div>
    </div>

    <div v-if="isNew && isAdmin" class="card">
      <label class="check"><input v-model="form.invite" type="checkbox" /><span>Make an invite link<span class="help" style="display: block">A one-time link, valid for 7 days, where they set their own console password. You get it on the next page.</span></span></label>
    </div>

    <div v-if="user" class="card">
      <h2>Lifecycle</h2>
      <div v-if="invite" class="notice">
        <p style="margin: 0 0 6px">Invite link for {{ user.user_name }}, valid until {{ when(invite.expires_at) }}. It is shown only now; send it to them.</p>
        <pre class="mono" style="white-space: pre-wrap; word-break: break-all; margin: 0 0 6px">{{ invite.url }}</pre>
        <button @click="copyInvite">{{ copied ? 'Copied' : 'Copy link' }}</button>
      </div>
      <p style="margin-top: 0">
        <StateBadge :state="user.state" />
        <span class="muted small" style="margin-left: 8px">{{ stateHelp[user.state] }}</span>
      </p>
      <p v-if="user.deprovisioned_at" class="muted small">Deprovisioned {{ when(user.deprovisioned_at) }}{{ user.idp_deleted ? ', and deleted in Okta' : '' }}.</p>
      <div v-if="isAdmin && !self" class="row" style="margin: 0">
        <button v-if="user.state === 'active' || user.state === 'invited'" :disabled="busy" @click="makeInvite">{{ user.state === 'invited' ? 'New invite link' : 'Invite link' }}</button>
        <button v-if="user.state === 'active' || user.state === 'invited'" :disabled="busy" @click="changing = 'suspend'">Suspend</button>
        <button v-if="user.state === 'suspended' || (user.state === 'deprovisioned' && !fromOkta)" :disabled="busy" @click="changing = 'activate'">Activate</button>
        <button v-if="user.state !== 'deprovisioned'" class="danger" :disabled="busy" @click="changing = 'deprovision'">Deprovision</button>
      </div>
      <p v-if="fromOkta" class="muted small" style="margin-bottom: 0">Okta deprovisions this user when they are unassigned or deactivated there.</p>
    </div>

    <div class="card">
      <h2>Console access</h2>
      <div class="field" style="max-width: 420px">
        <label for="role">Role</label>
        <select id="role" v-model="form.role" :disabled="!isAdmin">
          <option v-for="r in (['', 'viewer', 'operator', 'admin'] as Role[])" :key="r" :value="r">{{ roleNames[r] }}</option>
        </select>
        <p class="help">{{ roleHelp[form.role] }}</p>
        <p v-if="user && user.effective_role !== form.role && user.groups.length" class="help">Through their groups ({{ user.groups.join(', ') }}) they sign in as <strong>{{ roleNames[user.effective_role] }}</strong>.</p>
      </div>
      <div v-if="isNew" class="field" style="max-width: 420px">
        <label for="pw">Password</label>
        <input id="pw" v-model="form.password" type="password" autocomplete="new-password" placeholder="At least 10 characters; optional" />
        <p class="help">Leave empty for someone who only owns devices. You can set one later.</p>
      </div>
      <template v-else-if="isAdmin">
        <div v-if="pwNotice" class="notice">{{ pwNotice }}</div>
        <p class="muted small">{{ user?.has_password ? 'Has a password.' : 'No password yet: they cannot sign in.' }}</p>
        <div class="row" style="max-width: 520px">
          <input v-model="newPassword" type="password" autocomplete="new-password" placeholder="New password, at least 10 characters" aria-label="New password" />
          <button style="white-space: nowrap" :disabled="busy || newPassword.length < 10" @click="setPassword()">Set password</button>
          <button v-if="user?.has_password" class="danger" :disabled="busy" @click="setPassword(true)">Remove</button>
        </div>
      </template>
    </div>

    <div v-if="!isNew" class="card">
      <h2>Devices</h2>
      <p v-if="!devices.length" class="muted" style="margin: 0">No devices are assigned to this user. Assign one from its device page.</p>
      <ul v-else style="margin: 0; padding-left: 20px">
        <li v-for="d in devices" :key="d.id">
          <RouterLink :to="`/devices/${d.id}`">{{ d.hostname }}</RouterLink> <span class="muted small">{{ d.os_pretty_name }}</span>
          <StateBadge v-if="d.state !== 'enrolled'" :state="d.state" style="margin-left: 6px" />
          <span v-if="d.review_reason" class="badge warn" style="margin-left: 6px" :title="d.review_reason">needs review</span>
        </li>
      </ul>
    </div>

    <TimelineCard v-if="!isNew" :events="timeline" />
  </template>

  <div v-if="!isNew && isAdmin && !self" class="danger-zone">
    <button class="danger" :disabled="devices.length > 0" :title="devices.length ? 'Reassign their devices first, or deprovision the user to keep their history' : ''" @click="deleting = true">Delete user</button>
  </div>
  <ConfirmDialog v-if="changing" :title="changeCopy[changing].title" :confirm-label="changeCopy[changing].button" :danger="changeCopy[changing].danger" :busy="busy" @confirm="change" @cancel="changing = null">
    <p v-if="changing === 'suspend'" style="margin: 0">They are signed out and cannot sign in. Their devices stay assigned to them.</p>
    <p v-else-if="changing === 'activate'" style="margin: 0">They can sign in again (with a role and password) and be given devices.</p>
    <template v-else>
      <p style="margin-top: 0">They are signed out for good, their invite links stop working and no device can be assigned to them. Their record and history are kept.</p>
      <p style="margin-bottom: 0">Their {{ devices.length }} device{{ devices.length === 1 ? '' : 's' }}: <strong>{{ offboardingNames[offboarding] ?? offboarding }}</strong> (the offboarding rule on the Lifecycle page).</p>
    </template>
  </ConfirmDialog>
  <ConfirmDialog v-if="deleting" :title="`Delete ${user?.user_name}?`" confirm-label="Delete" danger :busy="busy" @confirm="remove" @cancel="deleting = false">
    <p style="margin: 0">The user and their history links are removed and they are signed out. To keep a record of someone who left, deprovision them instead. {{ fromOkta ? 'Okta provisions them again while they are assigned to the app there.' : '' }}</p>
  </ConfirmDialog>
</template>
