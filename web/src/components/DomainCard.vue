<script setup lang="ts">
import { computed, ref } from 'vue'
import type { CatalogDomain } from '../api'
import { fieldProblem } from '../catalog'
import FieldInput from './FieldInput.vue'

// One restriction in a profile: its form, or raw JSON for a domain the
// catalog doesn't know.
const props = defineProps<{ domain: string; info?: CatalogDomain; settings: Record<string, unknown>; open: boolean }>()
const emit = defineEmits<{ 'update:settings': [Record<string, unknown>]; 'update:open': [boolean]; remove: [] }>()

const showAdvanced = ref(false)
const basic = computed(() => props.info?.fields.filter((f) => !f.advanced) ?? [])
const advanced = computed(() => props.info?.fields.filter((f) => f.advanced) ?? [])
const problems = computed(() => props.info?.fields.filter((f) => fieldProblem(f, props.settings[f.key])).length ?? 0)

const summary = computed(() => {
  if (!props.info) return ''
  const on: string[] = []
  for (const f of props.info.fields) {
    const v = props.settings[f.key]
    if (v === undefined || v === null) continue
    if (f.type === 'bool') {
      if (v === true) on.push(f.label)
      else if (f.tristate) on.push(`${f.label}: off`)
    } else if (f.type === 'rows' && Array.isArray(v)) on.push(`${f.label}: ${v.length}`)
    else if (Array.isArray(v)) on.push(`${f.label}: ${v.join(', ')}`)
    else if (typeof v === 'object') on.push(f.label)
    else if (f.type === 'text') on.push(f.label)
    else on.push(`${f.label}: ${f.options?.find((o) => o.value === v)?.label ?? v}${f.unit ? ` ${f.unit}` : ''}`)
  }
  return on.length ? on.join(' · ') : 'Nothing set yet'
})

function setField(key: string, v: unknown) {
  const next = { ...props.settings }
  if (v === undefined) delete next[key]
  else next[key] = v
  emit('update:settings', next)
}

const raw = ref(JSON.stringify(props.settings, null, 2))
const rawError = ref('')
function setRaw(v: string) {
  raw.value = v
  try {
    const parsed = JSON.parse(v)
    if (typeof parsed !== 'object' || Array.isArray(parsed) || parsed === null) throw new Error('settings must be an object')
    rawError.value = ''
    emit('update:settings', parsed)
  } catch (e) {
    rawError.value = (e as Error).message
  }
}
</script>

<template>
  <section class="domain-card" :class="{ closed: !open }">
    <header>
      <button type="button" class="toggle" :aria-expanded="open" @click="emit('update:open', !open)">
        <span class="chev" aria-hidden="true">{{ open ? '▾' : '▸' }}</span>
        <span>
          <strong>{{ info?.title ?? domain }}</strong>
          <span class="badge idle" style="margin-left: 8px">{{ info?.category ?? 'Custom' }}</span>
          <span v-if="problems" class="badge bad" style="margin-left: 6px">{{ problems }} to fix</span>
          <span v-if="!open" class="muted summary">{{ summary }}</span>
        </span>
      </button>
      <button type="button" class="danger" @click="emit('remove')">Remove</button>
    </header>
    <div v-if="open" class="body">
      <p v-if="info" class="muted" style="margin: 0 0 4px">{{ info.summary }}</p>
      <p v-if="info?.platforms" class="muted small" style="margin: 0 0 14px">{{ info.platforms }}<template v-if="info.on_retire"> When the profile is removed or the device retired: {{ info.on_retire }}</template></p>
      <template v-if="info">
        <div class="fields">
          <FieldInput v-for="f in basic" :key="f.key" :field="f" :id-prefix="domain" :model-value="settings[f.key]" @update:model-value="(v) => setField(f.key, v)" />
        </div>
        <template v-if="advanced.length">
          <button type="button" class="link" @click="showAdvanced = !showAdvanced">{{ showAdvanced ? 'Hide' : 'Show' }} advanced settings ({{ advanced.length }})</button>
          <div v-if="showAdvanced" class="fields" style="margin-top: 10px">
            <FieldInput v-for="f in advanced" :key="f.key" :field="f" :id-prefix="domain" :model-value="settings[f.key]" @update:model-value="(v) => setField(f.key, v)" />
          </div>
        </template>
        <p class="muted small mono" style="margin: 12px 0 0">{{ domain }}</p>
      </template>
      <template v-else>
        <p class="muted">This server's catalog doesn't describe <code>{{ domain }}</code>, so its settings are edited as JSON.</p>
        <div v-if="rawError" class="error">{{ rawError }}</div>
        <textarea :value="raw" spellcheck="false" style="min-height: 140px" @input="setRaw(($event.target as HTMLTextAreaElement).value)" />
      </template>
    </div>
  </section>
</template>
