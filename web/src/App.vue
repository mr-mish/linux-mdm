<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { api, getToken, setToken, unauthorized, ApiError } from './api'
import { inviteToken, principal, roleNames } from './session'

const token = ref(getToken())
const mode = ref<'password' | 'token'>('password')
const userName = ref('')
const password = ref('')
const input = ref('')
const error = ref('')
const busy = ref(false)

async function signIn() {
  busy.value = true
  error.value = ''
  try {
    if (mode.value === 'password') {
      const res = await api.login(userName.value.trim(), password.value)
      setToken(res.token)
      principal.value = res.principal
      token.value = res.token
      password.value = ''
    } else {
      principal.value = await api.check(input.value.trim())
      setToken(input.value.trim())
      token.value = input.value.trim()
      input.value = ''
    }
  } catch (e) {
    if (e instanceof ApiError && (e.status === 401 || e.status === 403 || e.status === 429)) {
      error.value = mode.value === 'token' ? 'That admin token was not accepted.' : e.message
    } else {
      error.value = `Could not reach the server: ${(e as Error).message}`
    }
  } finally {
    busy.value = false
  }
}

// Accepting an invite: the user sets their password and is signed in.
const invitePw = ref('')
const invitePw2 = ref('')
const inviteDone = ref('')
async function acceptInvite() {
  if (!inviteToken.value) return
  if (invitePw.value !== invitePw2.value) {
    error.value = 'The two passwords differ.'
    return
  }
  busy.value = true
  error.value = ''
  try {
    const res = await api.acceptInvite(inviteToken.value, invitePw.value)
    invitePw.value = invitePw2.value = ''
    if (res.token) {
      setToken(res.token)
      principal.value = res.principal
      token.value = res.token
      inviteToken.value = null
    } else {
      inviteDone.value = 'Your password is set. You have no console role yet, so there is nothing to sign in to; an admin can give you one.'
    }
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `Could not reach the server: ${(e as Error).message}`
  } finally {
    busy.value = false
  }
}

function signOut() {
  if (token.value) api.logout().catch(() => {})
  setToken(null)
  token.value = null
  principal.value = null
}

// The server version, shown at the bottom of the navigation.
const serverVersion = ref('')
async function loadSession() {
  if (!token.value) return
  try {
    if (!principal.value) principal.value = await api.me()
    serverVersion.value = (await api.versions()).server_version
  } catch {
    /* older server or signed out */
  }
}
onMounted(loadSession)
watch(token, loadSession)

const onUnauthorized = () => {
  setToken(null)
  token.value = null
  principal.value = null
}
onMounted(() => unauthorized.addEventListener('unauthorized', onUnauthorized))
onUnmounted(() => unauthorized.removeEventListener('unauthorized', onUnauthorized))
</script>

<template>
  <div v-if="inviteToken" class="login">
    <form class="card" @submit.prevent="acceptInvite">
      <div class="brand" style="padding: 0 0 18px">
        <span class="logo"><svg width="16" height="16" viewBox="0 0 32 32"><path d="M7 24V8l9 9 9-9v16" stroke="white" stroke-width="3.5" fill="none" stroke-linejoin="round" /></svg></span>
        linux-mdm
      </div>
      <h1 style="margin-bottom: 6px">Set your password</h1>
      <template v-if="!inviteDone">
        <p class="muted" style="margin: 0 0 18px">You were invited to the device management console. Choose a password of at least 10 characters.</p>
        <div v-if="error" class="error">{{ error }}</div>
        <div class="field">
          <label for="ipw">Password</label>
          <input id="ipw" v-model="invitePw" type="password" autocomplete="new-password" autofocus />
        </div>
        <div class="field">
          <label for="ipw2">Password again</label>
          <input id="ipw2" v-model="invitePw2" type="password" autocomplete="new-password" />
        </div>
        <button class="primary" style="width: 100%" :disabled="busy || invitePw.length < 10 || !invitePw2">Set password and sign in</button>
      </template>
      <p v-else style="margin: 0">{{ inviteDone }}</p>
      <button type="button" class="link-button" @click="inviteToken = null; error = ''">Go to the sign-in page</button>
    </form>
  </div>
  <div v-else-if="!token" class="login">
    <form class="card" @submit.prevent="signIn">
      <div class="brand" style="padding: 0 0 18px">
        <span class="logo"><svg width="16" height="16" viewBox="0 0 32 32"><path d="M7 24V8l9 9 9-9v16" stroke="white" stroke-width="3.5" fill="none" stroke-linejoin="round" /></svg></span>
        linux-mdm
      </div>
      <h1 style="margin-bottom: 6px">Sign in</h1>
      <template v-if="mode === 'password'">
        <p class="muted" style="margin: 0 0 18px">Use the user name and password an admin gave you.</p>
        <div v-if="error" class="error">{{ error }}</div>
        <div class="field">
          <label for="user">User name</label>
          <input id="user" v-model="userName" autocomplete="username" autofocus />
        </div>
        <div class="field">
          <label for="pw">Password</label>
          <input id="pw" v-model="password" type="password" autocomplete="current-password" />
        </div>
        <button class="primary" style="width: 100%" :disabled="busy || !userName.trim() || !password">Sign in</button>
        <button type="button" class="link-button" @click="mode = 'token'; error = ''">Use the admin token instead</button>
      </template>
      <template v-else>
        <p class="muted" style="margin: 0 0 18px">The admin token the server was started with (<code>MDM_ADMIN_TOKEN</code>) always works, as the owner.</p>
        <div v-if="error" class="error">{{ error }}</div>
        <div class="field">
          <label for="tok">Admin token</label>
          <input id="tok" v-model="input" type="password" autocomplete="current-password" autofocus />
        </div>
        <button class="primary" style="width: 100%" :disabled="busy || !input.trim()">Sign in</button>
        <button type="button" class="link-button" @click="mode = 'password'; error = ''">Sign in with a user name instead</button>
      </template>
    </form>
  </div>
  <div v-else class="shell">
    <nav class="nav">
      <div class="brand">
        <span class="logo"><svg width="16" height="16" viewBox="0 0 32 32"><path d="M7 24V8l9 9 9-9v16" stroke="white" stroke-width="3.5" fill="none" stroke-linejoin="round" /></svg></span>
        linux-mdm
      </div>
      <RouterLink to="/devices">Devices</RouterLink>
      <RouterLink to="/profiles">Profiles</RouterLink>
      <RouterLink to="/policies">Policies</RouterLink>
      <RouterLink to="/scripts">Scripts</RouterLink>
      <RouterLink to="/groups">Groups</RouterLink>
      <RouterLink to="/attributes">Attributes</RouterLink>
      <RouterLink to="/users">Users</RouterLink>
      <RouterLink to="/lifecycle">Lifecycle</RouterLink>
      <RouterLink to="/security">Security</RouterLink>
      <RouterLink to="/audit">Audit log</RouterLink>
      <div class="spacer" />
      <div v-if="serverVersion" class="muted mono" style="font-size: 12px; padding: 0 12px 6px" title="Server version">v{{ serverVersion }}</div>
      <RouterLink v-if="principal" to="/account" class="small" :title="`Signed in as ${principal.name}`">
        {{ principal.owner ? 'Owner (admin token)' : principal.name }}<span class="muted" style="display: block">{{ roleNames[principal.role] }}</span>
      </RouterLink>
      <a href="#" @click.prevent="signOut">Sign out</a>
    </nav>
    <main class="main">
      <div v-if="principal?.role === 'viewer'" class="notice">You have the viewer role: you can look at everything, but saving and actions will be refused.</div>
      <RouterView :key="$route.path" />
    </main>
  </div>
</template>
