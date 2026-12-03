<script setup lang="ts">
import { setFlash, takeFlash } from '../flash'
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, ApiError, type Policy } from '../api'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { argName } from '../policy'

const props = defineProps<{ name?: string }>()
const router = useRouter()

const isNew = ref(!props.name)
const name = ref(props.name ?? '')
const category = ref('')
const notes = ref('')
const body = ref('#!/bin/sh\n# $4 and up are the values a policy sets.\necho "Hello from $2"\n')
const params = ref<string[]>(Array(8).fill(''))
const timeoutMin = ref<number | ''>('')
const osIDs = ref('')
const users = ref<Policy[]>([])

const error = ref('')
const notice = ref(takeFlash())
const busy = ref(false)
const loading = ref(!!props.name)
const deleting = ref(false)

onMounted(async () => {
  if (!props.name) return
  try {
    const [s, ps] = await Promise.all([api.script(props.name), api.policies()])
    category.value = s.category
    notes.value = s.notes
    body.value = s.body
    params.value = Array.from({ length: 8 }, (_, i) => s.parameters?.[i] ?? '')
    timeoutMin.value = s.timeout_seconds ? Math.round(s.timeout_seconds / 60) : ''
    osIDs.value = (s.os_ids ?? []).join(', ')
    users.value = ps.filter((p) => p.spec.scripts?.some((r) => r.name === props.name))
  } catch (e) {
    error.value = e instanceof ApiError && e.status === 404 ? `There is no script called ${props.name}.` : (e as Error).message
  } finally {
    loading.value = false
  }
})

async function save() {
  error.value = ''
  notice.value = ''
  busy.value = true
  try {
    const n = name.value.trim()
    if (isNew.value && (await api.scripts()).some((s) => s.name === n)) {
      error.value = `A script called ${n} already exists.`
      return
    }
    // Trailing empty labels are dropped; gaps in the middle stay.
    const labels = [...params.value]
    while (labels.length && !labels[labels.length - 1].trim()) labels.pop()
    await api.putScript(n, {
      category: category.value.trim(),
      notes: notes.value,
      body: body.value,
      parameters: labels.map((l) => l.trim()),
      timeout_seconds: timeoutMin.value === '' ? 0 : Math.round(Number(timeoutMin.value) * 60),
      os_ids: osIDs.value.split(/[\s,]+/).map((x) => x.trim().toLowerCase()).filter(Boolean),
    })
    notice.value = users.value.length ? 'Saved. Devices get the new script with their policies right away.' : 'Saved. Add it to a policy to run it on devices.'
    if (isNew.value) {
      isNew.value = false
      setFlash(notice.value)
      router.replace(`/scripts/edit/${encodeURIComponent(n)}`)
    }
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

async function remove() {
  busy.value = true
  try {
    await api.deleteScript(name.value)
    router.push('/scripts')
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
      <RouterLink to="/scripts" class="muted">← Scripts</RouterLink>
      <h1 style="margin-top: 4px">{{ isNew ? 'New script' : name }}</h1>
    </div>
    <div class="actions">
      <button class="primary" :disabled="busy || loading || !name.trim() || !body.trim()" @click="save">{{ busy ? 'Saving…' : 'Save' }}</button>
    </div>
  </div>
  <div v-if="error" class="error" role="alert">{{ error }}</div>
  <div v-if="notice" class="notice">{{ notice }}</div>

  <div v-if="loading" class="card empty">Loading…</div>
  <template v-else>
    <div class="card">
      <div class="grid-2" style="gap: 16px">
        <div class="field">
          <label for="sname">Name</label>
          <input id="sname" v-model="name" :disabled="!isNew" placeholder="lowercase-with-dashes, e.g. cleanup-tmp" autocomplete="off" />
        </div>
        <div class="field">
          <label for="scat">Category</label>
          <input id="scat" v-model="category" placeholder="Optional, e.g. Maintenance" />
        </div>
        <div class="field">
          <label for="stimeout">Time limit (minutes)</label>
          <input id="stimeout" v-model.number="timeoutMin" type="number" min="1" max="120" placeholder="10" />
          <p class="help">The script is stopped after this long. Up to 120 minutes.</p>
        </div>
        <div class="field">
          <label for="sos">Limit to operating systems</label>
          <input id="sos" v-model="osIDs" placeholder="Any, or e.g. ubuntu, debian, fedora" />
          <p class="help">The <code>os.id</code> values it runs on. Other devices skip it and say so in the run log.</p>
        </div>
      </div>
      <div class="field" style="margin-bottom: 0">
        <label for="snotes">Notes</label>
        <textarea id="snotes" v-model="notes" class="prose" style="min-height: 60px" placeholder="What the script does, for other admins" />
      </div>
    </div>

    <div class="card">
      <h2>Script</h2>
      <p class="muted small" style="margin-top: 0">Runs as root. Without a <code>#!</code> line it runs with <code>/bin/sh</code>. Everything it prints goes into the run log, and a non-zero exit fails the policy.</p>
      <textarea v-model="body" spellcheck="false" aria-label="Script" class="mono" style="min-height: 300px" />
    </div>

    <div class="card">
      <h2>Parameter labels</h2>
      <p class="muted small" style="margin-top: 0">Name the values a policy can pass in. Policies show these labels next to each box.</p>
      <div class="grid-2" style="gap: 4px 16px">
        <div v-for="(_, i) in params" :key="i" class="field" style="margin-bottom: 6px">
          <label :for="`sp${i}`" class="small">Parameter {{ i + 4 }} (<code>{{ argName(i + 4) }}</code>)</label>
          <input :id="`sp${i}`" v-model="params[i]" placeholder="Unused" />
        </div>
      </div>
    </div>

    <div v-if="!isNew" class="card">
      <h2>Used by</h2>
      <p v-if="!users.length" class="muted" style="margin: 0">No policy runs this script yet.</p>
      <span v-else class="chips">
        <RouterLink v-for="p in users" :key="p.name" :to="`/policies/edit/${encodeURIComponent(p.name)}`" class="chip">{{ p.name }}</RouterLink>
      </span>
    </div>
  </template>

  <div v-if="!isNew" class="danger-zone">
    <button class="danger" :disabled="users.length > 0" :title="users.length ? 'Remove it from its policies first' : ''" @click="deleting = true">Delete script</button>
  </div>
  <ConfirmDialog v-if="deleting" :title="`Delete ${name}?`" confirm-label="Delete" danger :busy="busy" @confirm="remove" @cancel="deleting = false">
    <p style="margin: 0">The script leaves the library. Past run logs stay.</p>
  </ConfirmDialog>
</template>
