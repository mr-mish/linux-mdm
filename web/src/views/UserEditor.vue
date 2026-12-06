<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Device, type Role, type User } from '../api'
import { setFlash, takeFlash } from '../flash'
import { isAdmin, principal, roleHelp, roleNames } from '../session'
import ConfirmDialog from '../components/ConfirmDialog.vue'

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
})
const devices = ref<Device[]>([])
const error = ref('')
const notice = ref(takeFlash())
const busy = ref(false)
const loading = ref(!isNew)

const fromOkta = computed(() => user.value?.source === 'scim')
const readOnly = computed(() => !isAdmin.value || fromOkta.value)
const self = computed(() => !!user.value && principal.value?.user_id === user.value.id)

async function load() {
  if (!props.id) return
  const [u, d] = await Promise.all([api.user(props.id), api.devices()])
  user.value = u
  devices.value = d.filter((x) => x.user?.id === u.id)
  form.value = { ...form.value, ...u, password: '' }
}
onMounted(async () => {
  try {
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
      router.replace(`/users/${encodeURIComponent(u.id)}`)
      return
    }
    delete (body as { password?: string }).password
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
      <label class="check"><input v-model="form.active" type="checkbox" :disabled="readOnly || self" /><span>Active<span class="help" style="display: block">Inactive users can't sign in, and their sessions end.</span></span></label>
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
        <li v-for="d in devices" :key="d.id"><RouterLink :to="`/devices/${d.id}`">{{ d.hostname }}</RouterLink> <span class="muted small">{{ d.os_pretty_name }}</span></li>
      </ul>
    </div>
  </template>

  <div v-if="!isNew && isAdmin && !self" class="danger-zone">
    <button class="danger" @click="deleting = true">Delete user</button>
  </div>
  <ConfirmDialog v-if="deleting" :title="`Delete ${user?.user_name}?`" confirm-label="Delete" danger :busy="busy" @confirm="remove" @cancel="deleting = false">
    <p style="margin: 0">Their devices become unassigned and they are signed out. {{ fromOkta ? 'Okta provisions them again while they are assigned to the app there.' : '' }}</p>
  </ConfirmDialog>
</template>
