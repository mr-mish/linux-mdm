<script setup lang="ts">
import { setFlash, takeFlash } from '../flash'
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Attribute } from '../api'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const props = defineProps<{ name?: string }>()
const router = useRouter()

const isNew = ref(!props.name)
const name = ref(props.name ?? '')
const description = ref('')
const dataType = ref<Attribute['data_type']>('string')
const inputType = ref<Attribute['input_type']>('script')
const script = ref('#!/bin/sh\n# Print the value, optionally inside <result></result>.\necho "<result>$(uname -r)</result>"\n')
const choices = ref('')
const enabled = ref(true)

const error = ref('')
const notice = ref(takeFlash())
const busy = ref(false)
const loading = ref(!!props.name)
const deleting = ref(false)

onMounted(async () => {
  if (!props.name) return
  try {
    const a = (await api.attributes()).find((x) => x.name === props.name)
    if (!a) {
      error.value = `There is no attribute called ${props.name}.`
      return
    }
    description.value = a.description
    dataType.value = a.data_type
    inputType.value = a.input_type
    script.value = a.script ?? ''
    choices.value = (a.choices ?? []).join('\n')
    enabled.value = a.enabled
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
    const n = name.value.trim()
    if (isNew.value && (await api.attributes()).some((a) => a.name === n)) {
      error.value = `An attribute called ${n} already exists.`
      return
    }
    await api.putAttribute(n, {
      description: description.value,
      data_type: dataType.value,
      input_type: inputType.value,
      script: inputType.value === 'script' ? script.value : '',
      choices: inputType.value === 'popup' ? choices.value.split('\n').map((c) => c.trim()).filter(Boolean) : [],
      enabled: enabled.value,
    })
    notice.value = inputType.value === 'script' ? 'Saved. Devices run the script at their next check-in.' : 'Saved. Set values for each device on its page.'
    if (isNew.value) {
      isNew.value = false
      setFlash(notice.value)
      router.replace(`/attributes/edit/${encodeURIComponent(n)}`)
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
    await api.deleteAttribute(name.value)
    router.push('/attributes')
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
      <RouterLink to="/attributes" class="muted">← Extension attributes</RouterLink>
      <h1 style="margin-top: 4px">{{ isNew ? 'New extension attribute' : name }}</h1>
    </div>
    <div class="actions">
      <button class="primary" :disabled="busy || loading || !name.trim()" @click="save">{{ busy ? 'Saving…' : 'Save' }}</button>
    </div>
  </div>
  <div v-if="error" class="error" role="alert">{{ error }}</div>
  <div v-if="notice" class="notice">{{ notice }}</div>

  <div v-if="loading" class="card empty">Loading…</div>
  <template v-else>
    <div class="card">
      <div class="grid-2" style="gap: 16px">
        <div class="field">
          <label for="aname">Name</label>
          <input id="aname" v-model="name" :disabled="!isNew" placeholder="lowercase_with_underscores, e.g. disk_encrypted" autocomplete="off" />
          <p class="help">Shows in inventory as <code>ea.{{ name.trim() || 'name' }}</code>.</p>
        </div>
        <div class="field">
          <label for="adesc">Description</label>
          <input id="adesc" v-model="description" placeholder="Optional" />
        </div>
        <div class="field">
          <label id="input-label">Input type</label>
          <div class="segmented wide" role="radiogroup" aria-labelledby="input-label">
            <button type="button" :class="{ active: inputType === 'script' }" @click="inputType = 'script'">Script</button>
            <button type="button" :class="{ active: inputType === 'text' }" @click="inputType = 'text'">Text field</button>
            <button type="button" :class="{ active: inputType === 'popup' }" @click="inputType = 'popup'">Pop-up menu</button>
          </div>
        </div>
        <div class="field">
          <label for="dtype">Data type</label>
          <select id="dtype" v-model="dataType">
            <option value="string">String</option>
            <option value="integer">Integer</option>
            <option value="date">Date (2026-12-31 or 2026-12-31 18:00:00)</option>
          </select>
          <p class="help">Decides which operators smart groups offer for it.</p>
        </div>
      </div>
      <label class="check"><input v-model="enabled" type="checkbox" /><span>Enabled<span class="help" style="display: block">A disabled script attribute stops running on devices.</span></span></label>
    </div>

    <div v-if="inputType === 'script'" class="card">
      <h2>Script</h2>
      <p class="muted small" style="margin-top: 0">Runs as root with a 30 second limit. Without a <code>#!</code> line it runs with <code>/bin/sh</code>. The value is the text inside <code>&lt;result&gt;&lt;/result&gt;</code>, or all of the output.</p>
      <textarea v-model="script" spellcheck="false" aria-label="Script" style="min-height: 260px" />
    </div>
    <div v-else-if="inputType === 'popup'" class="card">
      <h2>Choices</h2>
      <p class="muted small" style="margin-top: 0">One per line.</p>
      <textarea v-model="choices" spellcheck="false" aria-label="Choices" style="min-height: 160px" />
    </div>
  </template>

  <div v-if="!isNew" class="danger-zone">
    <button class="danger" @click="deleting = true">Delete attribute</button>
  </div>
  <ConfirmDialog v-if="deleting" :title="`Delete ${name}?`" confirm-label="Delete" danger :busy="busy" @confirm="remove" @cancel="deleting = false">
    <p style="margin: 0">Its values go away from every device. A smart group that uses it has to be changed first.</p>
  </ConfirmDialog>
</template>
