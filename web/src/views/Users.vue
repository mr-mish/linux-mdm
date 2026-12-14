<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, type Role, type ScimToken, type User, type UserGroup } from '../api'
import { usePoll } from '../poll'
import { ago } from '../format'
import { isAdmin, roleHelp, roleNames } from '../session'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import StateBadge from '../components/StateBadge.vue'

const router = useRouter()
const route = useRoute()
type Tab = 'users' | 'groups' | 'scim'
const tab = ref<Tab>((['users', 'groups', 'scim'] as Tab[]).includes(route.query.tab as Tab) ? (route.query.tab as Tab) : 'users')
function setTab(t: Tab) {
  tab.value = t
  router.replace({ query: { tab: t } })
}

const users = ref<User[]>([])
const groups = ref<UserGroup[]>([])
const scimBase = ref('')
const tokens = ref<ScimToken[]>([])
const { error, loading } = usePoll(async () => {
  const [u, g] = await Promise.all([api.users(), api.userGroups()])
  users.value = u
  groups.value = g
  if (isAdmin.value) {
    const s = await api.scim()
    scimBase.value = s.base_url
    tokens.value = s.tokens
  }
}, 5000)

const filter = ref('')
const showGone = ref(false)
const gone = computed(() => users.value.filter((u) => u.state === 'deprovisioned').length)
const shown = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const list = showGone.value ? users.value : users.value.filter((u) => u.state !== 'deprovisioned')
  if (!q) return list
  return list.filter((u) =>
    [u.user_name, u.email, u.display_name, u.given_name, u.family_name, u.department, ...u.groups].some((f) => f?.toLowerCase().includes(q)),
  )
})
const fullName = (u: User) => u.display_name || `${u.given_name} ${u.family_name}`.trim()
const roleBadge = (r: Role) => (r === 'admin' ? 'warn' : r === 'operator' ? 'info' : r === 'viewer' ? 'ok' : 'idle')

function open(u: User) {
  router.push(`/users/${encodeURIComponent(u.id)}`)
}

// --- groups ---
const editingGroup = ref<UserGroup | 'new' | null>(null)
const gName = ref('')
const gRole = ref<Role>('')
const gMembers = ref<string[]>([])
const gError = ref('')
const busy = ref(false)
function editGroup(g: UserGroup | 'new') {
  editingGroup.value = g
  gError.value = ''
  gName.value = g === 'new' ? '' : g.display_name
  gRole.value = g === 'new' ? '' : g.role
  gMembers.value = g === 'new' ? [] : [...g.members]
}
const scimGroup = computed(() => editingGroup.value !== 'new' && editingGroup.value?.source === 'scim')
async function saveGroup() {
  gError.value = ''
  busy.value = true
  try {
    const body = { display_name: gName.value.trim(), role: gRole.value, members: gMembers.value }
    if (editingGroup.value === 'new') await api.createUserGroup(body)
    else if (editingGroup.value) await api.updateUserGroup(editingGroup.value.id, body)
    groups.value = await api.userGroups()
    users.value = await api.users()
    editingGroup.value = null
  } catch (e) {
    gError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}
const deletingGroup = ref(false)
async function deleteGroup() {
  if (!editingGroup.value || editingGroup.value === 'new') return
  busy.value = true
  try {
    await api.deleteUserGroup(editingGroup.value.id)
    groups.value = await api.userGroups()
    editingGroup.value = null
  } catch (e) {
    gError.value = (e as Error).message
  } finally {
    busy.value = false
    deletingGroup.value = false
  }
}

// --- SCIM ---
const newToken = ref<{ token: string; base_url: string } | null>(null)
const tokenLabel = ref('Okta')
const scimError = ref('')
async function createToken() {
  scimError.value = ''
  busy.value = true
  try {
    const t = await api.createScimToken(tokenLabel.value)
    newToken.value = { token: t.token, base_url: t.base_url }
    tokens.value = (await api.scim()).tokens
  } catch (e) {
    scimError.value = (e as Error).message
  } finally {
    busy.value = false
  }
}
const revoking = ref<ScimToken | null>(null)
async function revokeToken() {
  if (!revoking.value) return
  busy.value = true
  try {
    await api.deleteScimToken(revoking.value.id)
    tokens.value = (await api.scim()).tokens
  } catch (e) {
    scimError.value = (e as Error).message
  } finally {
    busy.value = false
    revoking.value = null
  }
}
const copied = ref('')
async function copy(text: string, what: string) {
  try {
    await navigator.clipboard.writeText(text)
    copied.value = what
    setTimeout(() => (copied.value = ''), 1500)
  } catch {
    /* the text is selectable */
  }
}
</script>

<template>
  <div class="page-head">
    <h1>Users</h1>
    <div class="actions">
      <button v-if="isAdmin && tab === 'users'" class="primary" @click="router.push('/users/new')">New user</button>
      <button v-if="isAdmin && tab === 'groups'" class="primary" @click="editGroup('new')">New group</button>
    </div>
  </div>
  <p class="muted" style="margin-top: -6px">People who use your devices or sign in to this console. Add them here, or let Okta provision them over SCIM. A role, given to a user or to one of their groups, lets them sign in.</p>

  <div class="tabs" role="tablist">
    <button role="tab" :class="{ active: tab === 'users' }" :aria-selected="tab === 'users'" @click="setTab('users')">Users ({{ users.length }})</button>
    <button role="tab" :class="{ active: tab === 'groups' }" :aria-selected="tab === 'groups'" @click="setTab('groups')">Groups ({{ groups.length }})</button>
    <button v-if="isAdmin" role="tab" :class="{ active: tab === 'scim' }" :aria-selected="tab === 'scim'" @click="setTab('scim')">Okta SCIM</button>
  </div>
  <div v-if="error" class="error">{{ error }}</div>

  <template v-if="tab === 'users'">
    <div class="field" style="max-width: 360px">
      <input v-model="filter" placeholder="Search name, email, department or group" aria-label="Search users" />
    </div>
    <label v-if="gone" class="check" style="margin: -4px 0 10px"><input v-model="showGone" type="checkbox" /><span>Show {{ gone }} deprovisioned</span></label>
    <div class="card table-wrap" style="padding: 4px 6px">
      <table>
        <thead><tr><th>User</th><th>Department</th><th>Groups</th><th>Console role</th><th>Devices</th><th>Source</th></tr></thead>
        <tbody>
          <tr v-for="u in shown" :key="u.id" class="clickable" tabindex="0" @click="open(u)" @keydown.enter="open(u)">
            <td>
              <strong>{{ u.user_name }}</strong>
              <StateBadge v-if="u.state !== 'active'" :state="u.state" style="margin-left: 6px" />
              <div v-if="fullName(u) || u.email" class="muted small">{{ [fullName(u), u.email !== u.user_name ? u.email : ''].filter(Boolean).join(' · ') }}</div>
            </td>
            <td>{{ u.department || '—' }}</td>
            <td>{{ u.groups.length ? u.groups.join(', ') : '—' }}</td>
            <td>
              <span class="badge" :class="roleBadge(u.effective_role)">{{ roleNames[u.effective_role] }}</span>
              <div v-if="u.effective_role && !u.has_password" class="muted small">No password yet</div>
            </td>
            <td>{{ u.devices.length || '—' }}</td>
            <td><span class="badge" :class="u.source === 'scim' ? 'info' : 'idle'">{{ u.source === 'scim' ? 'Okta' : 'Console' }}</span></td>
          </tr>
          <tr v-if="!shown.length && !loading"><td colspan="6" class="empty">{{ users.length ? 'No user matches.' : 'No users yet.' }}</td></tr>
        </tbody>
      </table>
    </div>
  </template>

  <template v-else-if="tab === 'groups'">
    <p class="muted small" style="margin-top: 0">Give a group a role to let all its members sign in with it, for example map your Okta group <em>MDM Admins</em> to Admin. A user gets the highest role of their own and their groups'.</p>
    <div class="card table-wrap" style="padding: 4px 6px">
      <table>
        <thead><tr><th>Group</th><th>Members</th><th>Role it gives</th><th>Source</th><th>Updated</th></tr></thead>
        <tbody>
          <tr v-for="g in groups" :key="g.id" :class="{ clickable: isAdmin }" :tabindex="isAdmin ? 0 : -1" @click="isAdmin && editGroup(g)" @keydown.enter="isAdmin && editGroup(g)">
            <td><strong>{{ g.display_name }}</strong></td>
            <td>{{ g.members.length }}<div v-if="g.member_names.length" class="muted small">{{ g.member_names.slice(0, 4).join(', ') }}{{ g.member_names.length > 4 ? ` and ${g.member_names.length - 4} more` : '' }}</div></td>
            <td><span class="badge" :class="roleBadge(g.role)">{{ g.role ? roleNames[g.role] : 'None' }}</span></td>
            <td><span class="badge" :class="g.source === 'scim' ? 'info' : 'idle'">{{ g.source === 'scim' ? 'Okta' : 'Console' }}</span></td>
            <td>{{ ago(g.updated_at) }}</td>
          </tr>
          <tr v-if="!groups.length && !loading"><td colspan="5" class="empty">No groups yet. Push groups from Okta, or make one here.</td></tr>
        </tbody>
      </table>
    </div>
  </template>

  <template v-else-if="tab === 'scim' && isAdmin">
    <div class="card">
      <h2>Connect Okta</h2>
      <ol class="steps">
        <li>In Okta, add the app <strong>SCIM 2.0 Test App (Header Auth)</strong> from the integration catalog, or turn on SCIM provisioning in your own app.</li>
        <li>Under <em>Provisioning → Integration</em>, set the SCIM base URL and the API token below. Okta must be able to reach this URL over HTTPS with a publicly trusted certificate; see <code>docs/people/okta-scim.md</code> for putting a proxy in front.</li>
        <li>Turn on <em>Create Users</em>, <em>Update User Attributes</em> and <em>Deactivate Users</em>, assign people or groups to the app, and use <em>Push Groups</em> for groups.</li>
        <li>Back here, give the pushed groups a role on the Groups tab, and set a password for people who should sign in.</li>
      </ol>
      <div class="field">
        <label>SCIM base URL</label>
        <div class="row"><input :value="scimBase" readonly class="mono" aria-label="SCIM base URL" /><button @click="copy(scimBase, 'url')">{{ copied === 'url' ? 'Copied' : 'Copy' }}</button></div>
        <p class="help">Okta's "Unique identifier field for users" is <code>userName</code>.</p>
      </div>
    </div>

    <div class="card">
      <h2>API tokens</h2>
      <div v-if="scimError" class="error">{{ scimError }}</div>
      <div v-if="newToken" class="notice">
        <p style="margin: 0 0 8px">Copy this token into Okta now. It is not shown again.</p>
        <div class="row"><input :value="newToken.token" readonly class="mono" aria-label="New SCIM token" /><button @click="copy(newToken!.token, 'token')">{{ copied === 'token' ? 'Copied' : 'Copy' }}</button></div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Label</th><th>Created</th><th>Last used</th><th /></tr></thead>
          <tbody>
            <tr v-for="t in tokens" :key="t.id">
              <td>{{ t.label }}</td>
              <td>{{ ago(t.created_at) }}</td>
              <td>{{ t.last_used_at ? ago(t.last_used_at) : 'Never' }}</td>
              <td style="text-align: right"><button class="danger" @click="revoking = t">Revoke</button></td>
            </tr>
            <tr v-if="!tokens.length"><td colspan="4" class="empty">No tokens yet.</td></tr>
          </tbody>
        </table>
      </div>
      <div class="row" style="margin-top: 12px">
        <input v-model="tokenLabel" placeholder="Label, e.g. Okta" aria-label="Token label" style="max-width: 240px" />
        <button class="primary" :disabled="busy" @click="createToken">New token</button>
      </div>
    </div>
  </template>

  <div v-if="editingGroup" class="modal-back" @click.self="editingGroup = null">
    <form class="modal" role="dialog" aria-modal="true" @submit.prevent="saveGroup">
      <h2>{{ editingGroup === 'new' ? 'New group' : editingGroup.display_name }}</h2>
      <div v-if="gError" class="error">{{ gError }}</div>
      <p v-if="scimGroup" class="muted small">This group comes from Okta, which keeps its name and members. You can choose the role it gives.</p>
      <div v-else class="field">
        <label for="gname">Name</label>
        <input id="gname" v-model="gName" autocomplete="off" />
      </div>
      <div class="field">
        <label for="grole">Role it gives its members</label>
        <select id="grole" v-model="gRole">
          <option v-for="r in (['', 'viewer', 'operator', 'admin'] as Role[])" :key="r" :value="r">{{ r ? roleNames[r] : 'None' }}</option>
        </select>
        <p class="help">{{ roleHelp[gRole] }}</p>
      </div>
      <div v-if="!scimGroup" class="field">
        <label>Members</label>
        <div class="picker-list" style="max-height: 220px; margin-top: 0">
          <label v-for="u in users" :key="u.id" class="check" style="margin-bottom: 6px"><input v-model="gMembers" type="checkbox" :value="u.id" /><span>{{ u.user_name }}</span></label>
          <p v-if="!users.length" class="muted small">No users yet.</p>
        </div>
      </div>
      <div class="foot">
        <button v-if="editingGroup !== 'new'" type="button" class="danger" style="margin-right: auto" @click="deletingGroup = true">Delete</button>
        <button type="button" @click="editingGroup = null">Cancel</button>
        <button class="primary" :disabled="busy || (!scimGroup && !gName.trim())">Save</button>
      </div>
    </form>
  </div>
  <ConfirmDialog v-if="deletingGroup" title="Delete this group?" confirm-label="Delete" danger :busy="busy" @confirm="deleteGroup" @cancel="deletingGroup = false">
    <p style="margin: 0">Its members lose the role it gives. If it comes from Okta, Okta may push it again.</p>
  </ConfirmDialog>
  <ConfirmDialog v-if="revoking" :title="`Revoke ${revoking.label}?`" confirm-label="Revoke" danger :busy="busy" @confirm="revokeToken" @cancel="revoking = null">
    <p style="margin: 0">Okta stops being able to provision users until you give it a new token.</p>
  </ConfirmDialog>
</template>

<style scoped>
.steps { margin: 0 0 16px; padding-left: 20px; line-height: 1.6; }
</style>
