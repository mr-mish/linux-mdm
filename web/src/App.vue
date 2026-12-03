<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { api, getToken, setToken, unauthorized, ApiError } from './api'

const token = ref(getToken())
const input = ref('')
const error = ref('')
const busy = ref(false)

async function signIn() {
  busy.value = true
  error.value = ''
  try {
    await api.check(input.value.trim())
    setToken(input.value.trim())
    token.value = input.value.trim()
    input.value = ''
  } catch (e) {
    error.value = e instanceof ApiError && e.status === 401 ? 'That admin token was not accepted.' : `Could not reach the server: ${(e as Error).message}`
  } finally {
    busy.value = false
  }
}

function signOut() {
  setToken(null)
  token.value = null
}

// The server version, shown at the bottom of the navigation.
const serverVersion = ref('')
async function loadVersion() {
  if (!token.value) return
  try {
    serverVersion.value = (await api.versions()).server_version
  } catch {
    /* older server or signed out */
  }
}
onMounted(loadVersion)
watch(token, loadVersion)

const onUnauthorized = () => signOut()
onMounted(() => unauthorized.addEventListener('unauthorized', onUnauthorized))
onUnmounted(() => unauthorized.removeEventListener('unauthorized', onUnauthorized))
</script>

<template>
  <div v-if="!token" class="login">
    <form class="card" @submit.prevent="signIn">
      <div class="brand" style="padding: 0 0 18px">
        <span class="logo"><svg width="16" height="16" viewBox="0 0 32 32"><path d="M7 24V8l9 9 9-9v16" stroke="white" stroke-width="3.5" fill="none" stroke-linejoin="round" /></svg></span>
        linux-mdm
      </div>
      <h1 style="margin-bottom: 6px">Sign in</h1>
      <p class="muted" style="margin: 0 0 18px">Use the admin token the server was started with (<code>MDM_ADMIN_TOKEN</code>).</p>
      <div v-if="error" class="error">{{ error }}</div>
      <div class="field">
        <label for="tok">Admin token</label>
        <input id="tok" v-model="input" type="password" autocomplete="current-password" autofocus />
      </div>
      <button class="primary" style="width: 100%" :disabled="busy || !input.trim()">Sign in</button>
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
      <RouterLink to="/audit">Audit log</RouterLink>
      <div class="spacer" />
      <div v-if="serverVersion" class="muted mono" style="font-size: 12px; padding: 0 12px 6px" title="Server version">v{{ serverVersion }}</div>
      <a href="#" @click.prevent="signOut">Sign out</a>
    </nav>
    <main class="main">
      <RouterView :key="$route.path" />
    </main>
  </div>
</template>
