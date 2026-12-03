<script setup lang="ts">
import { setFlash, takeFlash } from '../flash'
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, type Criterion, type Device, type InventoryField } from '../api'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const props = defineProps<{ name?: string }>()
const route = useRoute()
const router = useRouter()

const isNew = ref(!props.name)
const name = ref(props.name ?? '')
const description = ref('')
const smart = ref(route.query.type !== 'static')
const criteria = ref<Criterion[]>([])
const members = ref<string[]>([])
const usedBy = ref<string[]>([])
const devices = ref<Device[]>([])
const fields = ref<InventoryField[]>([])

const preview = ref<string[] | null>(null)
const previewError = ref('')
const error = ref('')
const notice = ref(takeFlash())
const busy = ref(false)
const loading = ref(true)
const deleting = ref(false)
const filter = ref('')

const hostname = (id: string) => devices.value.find((d) => d.id === id)?.hostname ?? id
const field = (key: string) => fields.value.find((f) => f.key === key)

function blankRow(): Criterion {
  const f = fields.value.find((x) => x.key === 'os.id') ?? fields.value[0]
  return { and_or: criteria.value.length ? 'and' : undefined, field: f?.key ?? 'os.id', operator: f?.operators[0] ?? 'is', value: '' }
}

function onField(c: Criterion) {
  const ops = field(c.field)?.operators ?? []
  if (!ops.includes(c.operator)) c.operator = ops[0] ?? 'is'
}

function removeRow(i: number) {
  criteria.value.splice(i, 1)
  if (criteria.value[0]) criteria.value[0].and_or = undefined
}

const shownDevices = computed(() => {
  const q = filter.value.trim().toLowerCase()
  return devices.value.filter((d) => !q || d.hostname.toLowerCase().includes(q) || d.os_pretty_name.toLowerCase().includes(q))
})

function placeholder(c: Criterion) {
  if (c.operator.includes('days ago')) return 'number of days'
  const t = field(c.field)?.type
  if (t === 'date') return '2026-12-31'
  if (t === 'boolean') return 'true or false'
  if (c.operator.includes('regex')) return 'regular expression'
  if (c.operator.includes('like')) return 'text it contains'
  return 'value'
}

onMounted(async () => {
  try {
    const [ds, fs] = await Promise.all([api.devices(), api.inventoryFields()])
    devices.value = ds.filter((d) => !d.revoked_at)
    fields.value = fs
    if (props.name) {
      const g = await api.group(props.name)
      description.value = g.description
      smart.value = g.smart
      criteria.value = g.criteria ?? []
      members.value = g.members ?? []
      usedBy.value = g.used_by ?? []
    }
    if (smart.value && !criteria.value.length) criteria.value.push(blankRow())
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
})

// Preview who matches as the criteria change.
let timer: number | undefined
watch(
  criteria,
  () => {
    if (!smart.value) return
    window.clearTimeout(timer)
    timer = window.setTimeout(async () => {
      try {
        preview.value = (await api.previewGroup(criteria.value)).members
        previewError.value = ''
      } catch (e) {
        preview.value = null
        previewError.value = (e as Error).message
      }
    }, 400)
  },
  { deep: true },
)

async function save() {
  error.value = ''
  notice.value = ''
  busy.value = true
  try {
    const n = name.value.trim()
    if (isNew.value && (await api.groups()).some((g) => g.name === n)) {
      error.value = `A group called ${n} already exists.`
      return
    }
    const g = await api.putGroup(n, { description: description.value, smart: smart.value, criteria: smart.value ? criteria.value : [], members: smart.value ? [] : members.value })
    members.value = g.members
    notice.value = `Saved. ${g.members.length} device${g.members.length === 1 ? ' is' : 's are'} in this group now.`
    if (isNew.value) {
      isNew.value = false
      setFlash(notice.value)
      router.replace(`/groups/edit/${encodeURIComponent(n)}`)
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
    await api.deleteGroup(name.value)
    router.push('/groups')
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
      <RouterLink to="/groups" class="muted">← Groups</RouterLink>
      <h1 style="margin-top: 4px">{{ isNew ? (smart ? 'New smart group' : 'New static group') : name }}</h1>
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
          <label for="gname">Name</label>
          <input id="gname" v-model="name" :disabled="!isNew" placeholder="lowercase-with-dashes, e.g. ubuntu-laptops" autocomplete="off" />
        </div>
        <div class="field">
          <label for="gdesc">Description</label>
          <input id="gdesc" v-model="description" placeholder="Optional" />
        </div>
      </div>
      <p class="muted small" style="margin: 0">
        {{ smart ? 'Smart group: membership is worked out from inventory and kept up to date.' : 'Static group: membership changes only when you change it.' }}
        <template v-if="usedBy.length"> Used by {{ usedBy.join(', ') }}.</template>
      </p>
    </div>

    <div v-if="smart" class="card">
      <h2>Criteria</h2>
      <p class="muted small" style="margin-top: 0">“and” binds tighter than “or”. Use the brackets to group rows.</p>
      <div class="table-wrap">
        <table class="criteria">
          <thead><tr><th>And/or</th><th>(</th><th>Field</th><th>Operator</th><th>Value</th><th>)</th><th /></tr></thead>
          <tbody>
            <tr v-for="(c, i) in criteria" :key="i">
              <td>
                <select v-if="i > 0" v-model="c.and_or" aria-label="And or">
                  <option value="and">and</option>
                  <option value="or">or</option>
                </select>
              </td>
              <td><input v-model="c.open" type="checkbox" aria-label="Open bracket" /></td>
              <td>
                <select v-model="c.field" aria-label="Field" @change="onField(c)">
                  <option v-if="!field(c.field)" :value="c.field">{{ c.field }}</option>
                  <option v-for="f in fields" :key="f.key" :value="f.key">{{ f.key }}{{ f.attribute ? ' (attribute)' : '' }}</option>
                </select>
              </td>
              <td>
                <select v-model="c.operator" aria-label="Operator">
                  <option v-for="o in field(c.field)?.operators ?? [c.operator]" :key="o" :value="o">{{ o }}</option>
                </select>
              </td>
              <td>
                <input v-model="c.value" :list="`vals-${i}`" :placeholder="placeholder(c)" aria-label="Value" />
                <datalist :id="`vals-${i}`"><option v-for="v in field(c.field)?.values ?? []" :key="v" :value="v" /></datalist>
              </td>
              <td><input v-model="c.close" type="checkbox" aria-label="Close bracket" /></td>
              <td><button type="button" class="ghost" aria-label="Remove row" @click="removeRow(i)">✕</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <button type="button" class="add-domain" style="margin-top: 10px" @click="criteria.push(blankRow())">+ Add criterion</button>
    </div>

    <div class="card">
      <template v-if="smart">
        <h2>Matching devices today<span v-if="preview" class="muted"> ({{ preview.length }})</span></h2>
        <div v-if="previewError" class="error">{{ previewError }}</div>
        <div v-else-if="preview" class="chips">
          <span v-for="id in preview" :key="id" class="chip">{{ hostname(id) }}</span>
          <span v-if="!preview.length" class="muted">No device matches yet.</span>
        </div>
      </template>
      <template v-else>
        <h2>Members ({{ members.length }})</h2>
        <input v-model="filter" placeholder="Filter by hostname or OS" style="margin-bottom: 10px; max-width: 320px" />
        <div class="device-pick">
          <label v-for="d in shownDevices" :key="d.id" class="check">
            <input v-model="members" type="checkbox" :value="d.id" />
            <span>{{ d.hostname }} <span class="muted small">{{ d.os_pretty_name }} · {{ d.arch }}</span></span>
          </label>
          <p v-if="!devices.length" class="muted">No enrolled devices yet.</p>
        </div>
      </template>
    </div>
  </template>

  <div v-if="!isNew" class="danger-zone">
    <button class="danger" :disabled="usedBy.length > 0" :title="usedBy.length ? 'Remove it from the profiles that use it first' : ''" @click="deleting = true">Delete group</button>
  </div>
  <ConfirmDialog v-if="deleting" :title="`Delete ${name}?`" confirm-label="Delete" danger :busy="busy" @confirm="remove" @cancel="deleting = false">
    <p style="margin: 0">The group goes away. Devices in it are not changed.</p>
  </ConfirmDialog>
</template>

<style scoped>
.criteria td { padding: 4px 6px; vertical-align: middle; }
.criteria select, .criteria input:not([type='checkbox']) { min-width: 120px; }
.criteria input[type='checkbox'] { width: auto; }
</style>
