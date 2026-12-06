<script setup lang="ts">
import { ref } from 'vue'
import { api } from '../api'
import { principal, roleHelp, roleNames } from '../session'

const current = ref('')
const next = ref('')
const error = ref('')
const notice = ref('')
const busy = ref(false)

async function change() {
  error.value = ''
  notice.value = ''
  busy.value = true
  try {
    await api.changePassword(current.value, next.value)
    current.value = next.value = ''
    notice.value = 'Password changed.'
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="page-head"><h1>Your account</h1></div>
  <div v-if="principal" class="card">
    <div class="facts">
      <span class="muted">Signed in as</span><span>{{ principal.owner ? 'Owner, with the admin token' : principal.name }}</span>
      <span class="muted">Role</span><span>{{ roleNames[principal.role] }}: {{ roleHelp[principal.role] }}</span>
    </div>
  </div>
  <form v-if="principal && !principal.owner" class="card" style="max-width: 460px" @submit.prevent="change">
    <h2>Change password</h2>
    <div v-if="error" class="error">{{ error }}</div>
    <div v-if="notice" class="notice">{{ notice }}</div>
    <div class="field"><label for="cur">Current password</label><input id="cur" v-model="current" type="password" autocomplete="current-password" /></div>
    <div class="field"><label for="new">New password</label><input id="new" v-model="next" type="password" autocomplete="new-password" placeholder="At least 10 characters" /></div>
    <button class="primary" :disabled="busy || !current || next.length < 10">Change password</button>
  </form>
  <p v-else-if="principal?.owner" class="muted">The admin token is set with <code>MDM_ADMIN_TOKEN</code> in <code>deploy/.env</code>. Make yourself a user with the Admin role for day-to-day use and keep the token for emergencies.</p>
</template>
