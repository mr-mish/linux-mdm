<script setup lang="ts">
import { computed, ref } from 'vue'
import type { CatalogField } from '../api'
import { fieldProblem } from '../catalog'

// One setting. Emits undefined when the setting is cleared, so it is left
// out of the profile ("not managed").
const props = defineProps<{ field: CatalogField; modelValue: unknown; idPrefix: string }>()
const emit = defineEmits<{ 'update:modelValue': [unknown] }>()

const id = computed(() => `${props.idPrefix}-${props.field.key}`)
const problem = computed(() => fieldProblem(props.field, props.modelValue))
const set = (v: unknown) => emit('update:modelValue', v)

// bool
const tri = computed(() => (props.modelValue === true ? 'on' : props.modelValue === false ? 'off' : ''))
function setTri(v: string) {
  set(v === 'on' ? true : v === 'off' ? false : undefined)
}

// int
function setInt(e: Event) {
  const raw = (e.target as HTMLInputElement).value.trim()
  set(raw === '' ? undefined : Number(raw))
}

// string / text
function setText(e: Event) {
  const v = (e.target as HTMLInputElement).value
  set(v === '' ? undefined : v)
}

// list
const list = computed(() => (Array.isArray(props.modelValue) ? (props.modelValue as string[]) : []))
const draft = ref('')
function addItem(v = draft.value) {
  const items = v.split(/[\s,]+/).filter(Boolean).filter((x) => !list.value.includes(x))
  if (items.length) set([...list.value, ...items])
  draft.value = ''
}
function removeItem(i: number) {
  const next = list.value.filter((_, j) => j !== i)
  set(next.length ? next : undefined)
}
const suggestions = computed(() => (props.field.suggestions ?? []).filter((s) => !list.value.includes(s)))

// map
const entries = computed(() => Object.entries((props.modelValue as Record<string, unknown>) ?? {}))
const newKey = ref('')
const newVal = ref('')
function setEntry(k: string, v: string) {
  set({ ...(props.modelValue as Record<string, unknown>), [k]: v })
}
function removeEntry(k: string) {
  const m = { ...(props.modelValue as Record<string, unknown>) }
  delete m[k]
  set(Object.keys(m).length ? m : undefined)
}
function addEntry() {
  if (!newKey.value.trim()) return
  setEntry(newKey.value.trim(), newVal.value.trim())
  newKey.value = ''
  newVal.value = ''
}

// rows
const rows = computed(() => (Array.isArray(props.modelValue) ? (props.modelValue as Record<string, unknown>[]) : []))
function setRow(i: number, k: string, v: unknown) {
  const next = rows.value.map((r) => ({ ...r }))
  if (v === undefined) delete next[i][k]
  else next[i][k] = v
  set(next)
}
function addRow() {
  set([...rows.value, {}])
}
function removeRow(i: number) {
  const next = rows.value.filter((_, j) => j !== i)
  openRows.value = new Set()
  set(next.length ? next : undefined)
}
// Advanced sub-settings of an entry are folded away until asked for, or
// while one of them has a value.
const basicSubs = computed(() => props.field.fields?.filter((f) => !f.advanced) ?? [])
const advancedSubs = computed(() => props.field.fields?.filter((f) => f.advanced) ?? [])
const openRows = ref(new Set<number>())
function rowOpen(i: number) {
  return openRows.value.has(i) || advancedSubs.value.some((f) => rows.value[i]?.[f.key] !== undefined)
}
function toggleRow(i: number) {
  const next = new Set(openRows.value)
  if (next.has(i)) next.delete(i)
  else next.add(i)
  openRows.value = next
}

// object
function setSub(k: string, v: unknown) {
  const m = { ...((props.modelValue as Record<string, unknown>) ?? {}) }
  if (v === undefined) delete m[k]
  else m[k] = v
  set(Object.keys(m).length ? m : undefined)
}
</script>

<template>
  <div class="setting" :class="{ invalid: problem }">
    <template v-if="field.type === 'bool' && !field.tristate">
      <label class="check" :for="id">
        <input :id="id" type="checkbox" :checked="modelValue === true" @change="set(($event.target as HTMLInputElement).checked ? true : field.required ? false : undefined)" />
        <span>
          {{ field.label }}
          <span v-if="field.help" class="help">{{ field.help }}</span>
        </span>
      </label>
    </template>

    <template v-else>
      <label :for="id">{{ field.label }}<span v-if="field.required" class="req" aria-hidden="true"> *</span></label>
      <p v-if="field.help" class="help">{{ field.help }}</p>

      <div v-if="field.type === 'bool'" class="segmented" role="radiogroup" :aria-label="field.label">
        <button v-for="o in [{ v: '', l: 'Not managed' }, { v: 'on', l: 'On' }, { v: 'off', l: 'Off' }]" :key="o.v" type="button" :class="{ active: tri === o.v }" :aria-pressed="tri === o.v" @click="setTri(o.v)">{{ o.l }}</button>
      </div>

      <div v-else-if="field.type === 'int'" class="with-unit">
        <input :id="id" type="number" inputmode="numeric" :min="field.min" :max="field.max" :placeholder="field.placeholder ?? 'Not managed'" :value="modelValue ?? ''" @input="setInt" />
        <span v-if="field.unit" class="muted">{{ field.unit }}</span>
      </div>

      <select v-else-if="field.type === 'string' && field.options?.length" :id="id" :value="modelValue ?? ''" @change="setText">
        <option v-if="!field.required" value="">Not managed</option>
        <option v-for="o in field.options" :key="o.value" :value="o.value">{{ o.label }}</option>
      </select>

      <input v-else-if="field.type === 'string'" :id="id" :placeholder="field.placeholder" :value="modelValue ?? ''" @input="setText" />

      <textarea v-else-if="field.type === 'text'" :id="id" class="prose" rows="4" :placeholder="field.placeholder" :value="(modelValue as string) ?? ''" @input="setText" />

      <div v-else-if="field.type === 'list'" class="list-input">
        <div class="chips">
          <span v-for="(item, i) in list" :key="item" class="chip">
            {{ item }}
            <button type="button" :aria-label="`Remove ${item}`" @click="removeItem(i)">×</button>
          </span>
        </div>
        <div class="row">
          <input :id="id" v-model="draft" :placeholder="field.placeholder ? `Add, e.g. ${field.placeholder}` : 'Add'" @keydown.enter.prevent="addItem()" @blur="draft && addItem()" />
          <button type="button" :disabled="!draft.trim()" @click="addItem()">Add</button>
        </div>
        <div v-if="suggestions.length" class="suggest">
          <span class="muted">Suggestions:</span>
          <button v-for="s in suggestions" :key="s" type="button" class="link" @click="addItem(s)">+ {{ s }}</button>
        </div>
      </div>

      <div v-else-if="field.type === 'map'" class="map-input">
        <div v-for="[k, v] in entries" :key="k" class="row">
          <code class="key">{{ k }}</code>
          <input :value="String(v)" :aria-label="`Value for ${k}`" @input="setEntry(k, ($event.target as HTMLInputElement).value)" />
          <button type="button" :aria-label="`Remove ${k}`" @click="removeEntry(k)">×</button>
        </div>
        <div class="row">
          <input v-model="newKey" class="key" placeholder="key, e.g. vm.swappiness" aria-label="New key" />
          <input v-model="newVal" placeholder="value" aria-label="New value" @keydown.enter.prevent="addEntry" />
          <button type="button" :disabled="!newKey.trim()" @click="addEntry">Add</button>
        </div>
      </div>

      <div v-else-if="field.type === 'rows'" class="rows-input">
        <fieldset v-for="(row, i) in rows" :key="i" class="nested">
          <legend class="small muted">
            {{ i + 1 }}
            <button type="button" class="link" :aria-label="`Remove entry ${i + 1} of ${field.label}`" @click="removeRow(i)">Remove</button>
          </legend>
          <FieldInput v-for="sub in basicSubs" :key="sub.key" :field="sub" :id-prefix="`${id}-${i}`" :model-value="row[sub.key]" @update:model-value="(v) => setRow(i, sub.key, v)" />
          <template v-if="advancedSubs.length">
            <button type="button" class="link small" :aria-expanded="rowOpen(i)" @click="toggleRow(i)">{{ rowOpen(i) ? 'Fewer options' : `More options (${advancedSubs.length})` }}</button>
            <template v-if="rowOpen(i)">
              <FieldInput v-for="sub in advancedSubs" :key="sub.key" :field="sub" :id-prefix="`${id}-${i}`" :model-value="row[sub.key]" @update:model-value="(v) => setRow(i, sub.key, v)" />
            </template>
          </template>
        </fieldset>
        <button :id="id" type="button" :disabled="field.max !== undefined && rows.length >= field.max" @click="addRow">+ Add</button>
      </div>

      <fieldset v-else-if="field.type === 'object'" class="nested">
        <FieldInput v-for="sub in field.fields" :key="sub.key" :field="sub" :id-prefix="id" :model-value="(modelValue as Record<string, unknown>)?.[sub.key]" @update:model-value="(v) => setSub(sub.key, v)" />
      </fieldset>
    </template>
    <p v-if="problem" class="problem">{{ problem }}</p>
  </div>
</template>
