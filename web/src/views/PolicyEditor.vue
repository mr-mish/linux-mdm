<script setup lang="ts">
import { setFlash, takeFlash } from '../flash'
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, ApiError, type Device, type Frequency, type Group, type PolicyRequest, type PolicyRun, type Script, type SelfService, type Trigger } from '../api'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import ScopeList from '../components/ScopeList.vue'
import RunLog from '../components/RunLog.vue'
import SelfServiceFields from '../components/SelfServiceFields.vue'
import { argName, frequencyNames, frequencyOrder, triggerHelp, triggerNames, triggerOrder } from '../policy'

const props = defineProps<{ name?: string }>()
const router = useRouter()

const isNew = ref(!props.name)
const name = ref(props.name ?? '')
const category = ref('')
const enabled = ref(true)
const triggers = ref<Trigger[]>(['check_in'])
const customEvent = ref('')
const frequency = ref<Frequency>('once_per_computer')

const scope = ref<'none' | 'all' | 'some'>('all')
const picked = ref<string[]>([])
const excluded = ref<string[]>([])
const showExclusions = ref(false)

interface ScriptRow { name: string; priority: 'before' | 'after' | 'reboot'; params: string[] }
interface PackageRow { action: 'install' | 'remove'; names: string; debian: string; fedora: string }
const scripts = ref<ScriptRow[]>([])
const packages = ref<PackageRow[]>([])
const command = ref('')
const deleteFiles = ref('')
const killProcs = ref('')
const updateInventory = ref(false)

const selfService = ref<SelfService | undefined>()
const startMessage = ref('')
const deferHours = ref(0)
const finishMessage = ref('')
const deferChoices: [number, string][] = [[0, "Don't allow"], [1, 'Up to 1 hour'], [4, 'Up to 4 hours'], [8, 'Up to 8 hours'], [24, 'Up to 1 day'], [72, 'Up to 3 days'], [168, 'Up to 1 week']]
const retryOn = ref<'' | 'check_in' | 'trigger'>('')
const retryAttempts = ref(3)
const days = ref<string[]>([])
const startTime = ref('')
const endTime = ref('')
const wiredOnly = ref(false)
const networks = ref('')
const activeFrom = ref('')
const activeUntil = ref('')
const showLimits = ref(false)
const dayNames: [string, string][] = [['mon', 'Mon'], ['tue', 'Tue'], ['wed', 'Wed'], ['thu', 'Thu'], ['fri', 'Fri'], ['sat', 'Sat'], ['sun', 'Sun']]

// datetime-local inputs work in local time without a zone.
function toLocalInput(iso?: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}
const fromLocalInput = (v: string) => (v ? new Date(v).toISOString() : undefined)

const library = ref<Script[]>([])
const devices = ref<Device[]>([])
const groupList = ref<Group[]>([])
const runs = ref<PolicyRun[]>([])
const version = ref(0)
const deviceCount = ref(0)

const error = ref('')
const notice = ref(takeFlash())
const busy = ref(false)
const loading = ref(true)
const deleting = ref(false)
const flushing = ref(false)
const addScript = ref('')

const words = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
const lines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean)
const scriptByName = (n: string) => library.value.find((s) => s.name === n)
const labelsFor = (n: string) => (scriptByName(n)?.parameters ?? []).map((l, i) => ({ i, label: l })).filter((x) => x.label)
const hostname = (id: string) => devices.value.find((d) => d.id === id)?.hostname ?? id

onMounted(async () => {
  try {
    const [lib, devs, gs] = await Promise.all([api.scripts(), api.devices(), api.groups()])
    library.value = lib
    devices.value = devs.filter((d) => !d.revoked_at)
    groupList.value = gs
    if (props.name) {
      const p = await api.policy(props.name)
      category.value = p.category
      enabled.value = p.enabled
      triggers.value = p.triggers
      customEvent.value = p.custom_event
      frequency.value = p.frequency
      const t = p.targets ?? []
      scope.value = t.includes('all') ? 'all' : t.length ? 'some' : 'none'
      picked.value = t.filter((x) => x !== 'all')
      excluded.value = p.exclusions ?? []
      showExclusions.value = excluded.value.length > 0
      scripts.value = (p.spec.scripts ?? []).map((r) => ({ name: r.name, priority: r.priority, params: Array.from({ length: 8 }, (_, i) => r.parameters?.[i] ?? '') }))
      packages.value = (p.spec.packages ?? []).map((k) => ({
        action: k.action,
        names: (k.names ?? []).join(' '),
        debian: (k.by_family?.debian ?? []).join(' '),
        fedora: (k.by_family?.fedora ?? []).join(' '),
      }))
      command.value = p.spec.files?.command ?? ''
      deleteFiles.value = (p.spec.files?.delete_files ?? []).join('\n')
      killProcs.value = (p.spec.files?.kill_processes ?? []).join('\n')
      updateInventory.value = !!p.spec.maintenance?.update_inventory
      selfService.value = p.self_service
      startMessage.value = p.user_interaction?.message ?? ''
      deferHours.value = p.user_interaction?.defer_hours ?? 0
      finishMessage.value = p.user_interaction?.finish_message ?? ''
      if (deferHours.value && !deferChoices.some(([h]) => h === deferHours.value)) deferChoices.push([deferHours.value, `Up to ${deferHours.value} hours`])
      retryOn.value = p.retry?.on ?? ''
      retryAttempts.value = p.retry?.attempts ?? 3
      const l = p.limits ?? {}
      days.value = l.days ?? []
      startTime.value = l.start ?? ''
      endTime.value = l.end ?? ''
      wiredOnly.value = !!l.wired_only
      networks.value = (l.networks ?? []).join('\n')
      activeFrom.value = toLocalInput(l.active_from)
      activeUntil.value = toLocalInput(l.active_until)
      showLimits.value = !!p.limits
      version.value = p.version
      deviceCount.value = p.devices
      await loadRuns()
    }
  } catch (e) {
    error.value = e instanceof ApiError && e.status === 404 ? `There is no policy called ${props.name}.` : (e as Error).message
  } finally {
    loading.value = false
  }
})

async function loadRuns() {
  runs.value = await api.policyRuns(name.value, 100)
}

function toggleTrigger(t: Trigger, on: boolean) {
  triggers.value = on ? [...triggers.value, t] : triggers.value.filter((x) => x !== t)
}

function pickScript() {
  if (!addScript.value) return
  scripts.value.push({ name: addScript.value, priority: 'after', params: Array(8).fill('') })
  addScript.value = ''
}

const userFrequency = computed(() => frequency.value === 'once_per_user' || frequency.value === 'once_per_user_per_computer')
const userTriggerless = computed(() => userFrequency.value && !triggers.value.includes('login'))

function request(): PolicyRequest {
  const targets = scope.value === 'all' ? ['all'] : scope.value === 'some' ? picked.value : []
  const files = { command: command.value.trim(), delete_files: lines(deleteFiles.value), kill_processes: lines(killProcs.value) }
  return {
    enabled: enabled.value,
    category: category.value.trim(),
    triggers: triggerOrder.filter((t) => triggers.value.includes(t)),
    custom_event: triggers.value.includes('custom') ? customEvent.value.trim() : '',
    frequency: frequency.value,
    targets,
    exclusions: scope.value === 'none' ? [] : excluded.value,
    scripts: scripts.value.map((r) => {
      const ps = [...r.params]
      while (ps.length && !ps[ps.length - 1]) ps.pop()
      return { name: r.name, priority: r.priority, parameters: ps }
    }),
    packages: packages.value.map((k) => {
      const by: Record<string, string[]> = {}
      if (words(k.debian).length) by.debian = words(k.debian)
      if (words(k.fedora).length) by.fedora = words(k.fedora)
      return { action: k.action, names: words(k.names), by_family: by }
    }),
    files: files.command || files.delete_files.length || files.kill_processes.length ? files : undefined,
    maintenance: updateInventory.value ? { update_inventory: true } : undefined,
    self_service: selfService.value,
    user_interaction:
      startMessage.value.trim() || finishMessage.value.trim()
        ? { message: startMessage.value.trim(), defer_hours: startMessage.value.trim() ? deferHours.value : 0, finish_message: finishMessage.value.trim() }
        : undefined,
    retry: retryOn.value && frequency.value !== 'ongoing' ? { on: retryOn.value, attempts: Number(retryAttempts.value) } : undefined,
    limits: {
      days: days.value.length ? dayNames.map(([d]) => d).filter((d) => days.value.includes(d)) : undefined,
      start: startTime.value || undefined,
      end: endTime.value || undefined,
      wired_only: wiredOnly.value || undefined,
      networks: words(networks.value).length ? words(networks.value) : undefined,
      active_from: fromLocalInput(activeFrom.value),
      active_until: fromLocalInput(activeUntil.value),
    },
  }
}

function toggleDay(d: string, on: boolean) {
  days.value = on ? [...days.value, d] : days.value.filter((x) => x !== d)
}

async function save() {
  error.value = ''
  notice.value = ''
  busy.value = true
  try {
    const n = name.value.trim()
    if (isNew.value && (await api.policies()).some((p) => p.name === n)) {
      error.value = `A policy called ${n} already exists.`
      return
    }
    const p = await api.putPolicy(n, request())
    version.value = p.version
    deviceCount.value = p.devices
    notice.value = !p.enabled
      ? 'Saved. The policy is disabled, so devices drop it.'
      : p.devices
        ? `Saved. ${p.devices} device${p.devices === 1 ? '' : 's'} get the policy now and run it at the next trigger.`
        : 'Saved. No device is in scope yet.'
    if (isNew.value) {
      isNew.value = false
      setFlash(notice.value)
      router.replace(`/policies/edit/${encodeURIComponent(n)}`)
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
    await api.deletePolicy(name.value)
    router.push('/policies')
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
    deleting.value = false
  }
}

async function flush() {
  busy.value = true
  try {
    await api.flushPolicy(name.value)
    notice.value = 'Flushed. Every device forgets it ran this policy and runs it again at the next trigger.'
    await loadRuns()
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    busy.value = false
    flushing.value = false
  }
}
</script>

<template>
  <div class="page-head">
    <div>
      <RouterLink to="/policies" class="muted">← Policies</RouterLink>
      <h1 style="margin-top: 4px">{{ isNew ? 'New policy' : name }}<span v-if="version" class="muted small" style="font-weight: 400"> v{{ version }}</span></h1>
    </div>
    <div class="actions">
      <button class="primary" :disabled="busy || loading || !name.trim() || (!triggers.length && !selfService)" @click="save">{{ busy ? 'Saving…' : 'Save' }}</button>
    </div>
  </div>
  <div v-if="error" class="error" role="alert">{{ error }}</div>
  <div v-if="notice" class="notice">{{ notice }}</div>

  <div v-if="loading" class="card empty">Loading…</div>
  <template v-else>
    <div class="card">
      <h2>General</h2>
      <div class="grid-2" style="gap: 16px">
        <div class="field">
          <label for="pname">Name</label>
          <input id="pname" v-model="name" :disabled="!isNew" placeholder="lowercase-with-dashes, e.g. nightly-cleanup" autocomplete="off" />
        </div>
        <div class="field">
          <label for="pcat">Category</label>
          <input id="pcat" v-model="category" placeholder="Optional, e.g. Maintenance" />
        </div>
      </div>
      <label class="check" style="margin-bottom: 14px"><input v-model="enabled" type="checkbox" /><span>Enabled<span class="help">A disabled policy is taken off every device and stops running.</span></span></label>

      <div class="grid-2" style="gap: 16px">
        <fieldset class="field" style="border: none; padding: 0; margin: 0">
          <legend style="font-weight: 600; margin-bottom: 6px">Triggers</legend>
          <label v-for="t in triggerOrder" :key="t" class="check" style="margin-bottom: 8px">
            <input type="checkbox" :checked="triggers.includes(t)" @change="toggleTrigger(t, ($event.target as HTMLInputElement).checked)" />
            <span>{{ triggerNames[t] }}<span class="help">{{ triggerHelp[t] }}</span></span>
          </label>
          <div v-if="triggers.includes('custom')" class="field" style="margin: 4px 0 0 26px">
            <label for="pevent">Event name</label>
            <input id="pevent" v-model="customEvent" placeholder="e.g. reset-browser" autocomplete="off" />
            <p class="help">Run it on a device with <code>sudo mdm-agent policy --event {{ customEvent.trim() || 'NAME' }}</code>.</p>
          </div>
          <p v-if="!triggers.length && !selfService" class="help" style="color: var(--bad)">Choose at least one trigger, or offer the policy in Self Service.</p>
          <p v-else-if="!triggers.length" class="help">No trigger: it runs only when a user runs it from Self Service.</p>
        </fieldset>
        <div class="field">
          <label for="pfreq">Execution frequency</label>
          <select id="pfreq" v-model="frequency">
            <option v-for="f in frequencyOrder" :key="f" :value="f">{{ frequencyNames[f] }}</option>
          </select>
          <p class="help">
            <template v-if="frequency === 'ongoing'">Runs every time a trigger fires.</template>
            <template v-else-if="frequency === 'once_per_computer'">Runs once on each device. Flush the logs to run it again.</template>
            <template v-else-if="frequency === 'once_per_user'">Runs once for each user, on whichever device they log in to first.</template>
            <template v-else-if="frequency === 'once_per_user_per_computer'">Runs once for each user on each device.</template>
            <template v-else>At most this often on each device.</template>
            <template v-if="frequency !== 'ongoing'"> A failed run counts as a run unless it is set to retry.</template>
          </p>
          <template v-if="frequency !== 'ongoing'">
            <label for="pretry" style="margin-top: 12px">If it fails</label>
            <div class="row" style="margin: 0">
              <select id="pretry" v-model="retryOn" style="width: auto">
                <option value="">Don't retry</option>
                <option value="check_in">Retry at the next check-in</option>
                <option value="trigger">Retry the next time it's triggered</option>
              </select>
              <template v-if="retryOn">
                <input id="pattempts" v-model.number="retryAttempts" type="number" min="1" max="10" style="width: 80px" aria-label="Retry attempts" />
                <span class="muted">more {{ retryAttempts === 1 ? 'time' : 'times' }}</span>
              </template>
            </div>
          </template>
          <p v-if="userTriggerless" class="help" style="color: var(--warn)">Per-user policies only run when someone is logged in. Add the Login trigger so they run as soon as a user signs in.</p>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Scope</h2>
      <div class="field" style="margin-bottom: 0">
        <div class="segmented" role="radiogroup" aria-label="Scope">
          <button type="button" :class="{ active: scope === 'all' }" @click="scope = 'all'">All devices</button>
          <button type="button" :class="{ active: scope === 'some' }" @click="scope = 'some'">Selected groups and devices</button>
          <button type="button" :class="{ active: scope === 'none' }" @click="scope = 'none'">Nobody yet</button>
        </div>
        <ScopeList v-if="scope === 'some'" v-model="picked" :groups="groupList" :devices="devices" label="Scope" />
        <template v-if="scope !== 'none'">
          <button v-if="!showExclusions" type="button" class="link-button" @click="showExclusions = true">+ Exclude groups or devices</button>
          <div v-else class="exclusions">
            <label>Except</label>
            <p class="help">Excluded devices never run this policy, even when the scope includes them.</p>
            <ScopeList v-model="excluded" :groups="groupList" :devices="devices" label="Exclude" />
          </div>
        </template>
      </div>
    </div>

    <SelfServiceFields v-model="selfService" kind="policy" :fallback-name="name" />

    <div class="card">
      <h2>User interaction</h2>
      <p class="muted small" style="margin-top: 0">Shown to the user logged in at the device. Without one, or without a desktop, the policy runs without asking.</p>
      <div class="grid-2" style="gap: 16px">
        <div class="field">
          <label for="pmsg">Message before it runs</label>
          <textarea id="pmsg" v-model="startMessage" class="prose" style="min-height: 60px" placeholder="e.g. Firefox will close for an update." />
        </div>
        <div class="field">
          <label for="pfinish">Message when it's done</label>
          <textarea id="pfinish" v-model="finishMessage" class="prose" style="min-height: 60px" placeholder="e.g. Firefox is up to date." />
        </div>
        <div class="field" style="margin-bottom: 0">
          <label for="pdefer">Let the user put it off</label>
          <select id="pdefer" v-model.number="deferHours" :disabled="!startMessage.trim()" style="width: auto">
            <option v-for="[h, l] in deferChoices" :key="h" :value="h">{{ l }}</option>
          </select>
          <p class="help">{{ deferHours && startMessage.trim() ? 'The user gets Run now and Later, is asked again an hour after Later, and once the time is up it runs after a notice.' : 'The message is a notice; the policy runs right away.' }}</p>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="row" style="justify-content: space-between">
        <h2 style="margin: 0">Limits</h2>
        <button v-if="!showLimits" type="button" class="link-button" @click="showLimits = true">+ Limit when and where it runs</button>
      </div>
      <p v-if="!showLimits" class="muted small" style="margin: 6px 0 0">Runs any day, at any time, on any network.</p>
      <template v-else>
        <p class="muted small">Days and hours are in each device's own time zone. Outside them a trigger is ignored, and the policy runs at the next trigger that falls inside.</p>
        <div class="grid-2" style="gap: 16px">
          <fieldset class="field" style="border: none; padding: 0; margin: 0">
            <legend style="font-weight: 600; margin-bottom: 6px">Days</legend>
            <div class="days">
              <label v-for="[d, l] in dayNames" :key="d" class="check"><input type="checkbox" :checked="days.includes(d)" @change="toggleDay(d, ($event.target as HTMLInputElement).checked)" /><span>{{ l }}</span></label>
            </div>
            <p class="help">None ticked means every day.</p>
          </fieldset>
          <div class="field">
            <label for="pstart">Hours</label>
            <div class="row" style="margin: 0">
              <input id="pstart" v-model="startTime" type="time" aria-label="From" style="width: auto" />
              <span class="muted">to</span>
              <input id="pend" v-model="endTime" type="time" aria-label="Until" style="width: auto" />
            </div>
            <p class="help">An end before the start spans midnight, e.g. 22:00 to 06:00.</p>
          </div>
          <div class="field">
            <label for="pnets">Networks</label>
            <textarea id="pnets" v-model="networks" class="mono" style="min-height: 60px" placeholder="Any, or e.g. 10.20.0.0/16" />
            <label class="check" style="margin-top: 6px"><input v-model="wiredOnly" type="checkbox" /><span>Only on a wired connection</span></label>
          </div>
          <div class="field">
            <label for="pfrom">Active from</label>
            <input id="pfrom" v-model="activeFrom" type="datetime-local" />
            <label for="puntil" style="margin-top: 8px">Expires</label>
            <input id="puntil" v-model="activeUntil" type="datetime-local" />
            <p class="help">In your time zone. Leave empty for no start or end date.</p>
          </div>
        </div>
      </template>
    </div>

    <p class="muted small" style="margin: 18px 0 0">Each run goes in this order: scripts set to run before, packages, files and processes, scripts set to run after, then maintenance. Scripts set to run at reboot wait for the device's next startup.</p>

    <div class="card">
      <h2>Scripts</h2>
      <div v-for="(r, i) in scripts" :key="i" class="payload">
        <div class="row" style="justify-content: space-between">
          <strong>
            <RouterLink :to="`/scripts/edit/${encodeURIComponent(r.name)}`">{{ r.name }}</RouterLink>
            <span v-if="!scriptByName(r.name)" class="badge bad" style="margin-left: 6px">missing</span>
            <span v-else-if="scriptByName(r.name)?.os_ids?.length" class="muted small" style="font-weight: 400"> · only on {{ scriptByName(r.name)?.os_ids?.join(', ') }}</span>
          </strong>
          <div class="row" style="margin: 0">
            <select v-model="r.priority" :aria-label="`When ${r.name} runs`" style="width: auto">
              <option value="before">Before other payloads</option>
              <option value="after">After other payloads</option>
              <option value="reboot">At the next startup</option>
            </select>
            <button type="button" class="ghost" :aria-label="`Remove ${r.name}`" @click="scripts.splice(i, 1)">Remove</button>
          </div>
        </div>
        <div v-if="labelsFor(r.name).length" class="grid-2" style="gap: 4px 16px; margin-top: 8px">
          <div v-for="p in labelsFor(r.name)" :key="p.i" class="field" style="margin-bottom: 4px">
            <label :for="`p${i}-${p.i}`" class="small">{{ p.label }} <span class="muted">({{ argName(p.i + 4) }})</span></label>
            <input :id="`p${i}-${p.i}`" v-model="r.params[p.i]" />
          </div>
        </div>
        <p v-else class="muted small" style="margin: 6px 0 0">This script takes no parameters.</p>
      </div>
      <div class="row" style="margin-top: 8px">
        <select v-model="addScript" aria-label="Script to add" style="max-width: 320px">
          <option value="">Add a script from the library…</option>
          <option v-for="s in library" :key="s.name" :value="s.name">{{ s.name }}{{ s.category ? ` (${s.category})` : '' }}</option>
        </select>
        <button type="button" :disabled="!addScript" @click="pickScript">Add</button>
        <RouterLink v-if="!library.length" to="/scripts/new" class="small">Create a script</RouterLink>
      </div>
    </div>

    <div class="card">
      <h2>Packages</h2>
      <p class="muted small" style="margin-top: 0">Installed or removed with apt or dnf, whichever the device has. Add names that differ between distributions under Debian and Fedora family.</p>
      <div v-for="(k, i) in packages" :key="i" class="payload">
        <div class="row" style="justify-content: space-between">
          <div class="segmented" role="radiogroup" :aria-label="`Package action ${i + 1}`">
            <button type="button" :class="{ active: k.action === 'install' }" @click="k.action = 'install'">Install</button>
            <button type="button" :class="{ active: k.action === 'remove' }" @click="k.action = 'remove'">Remove</button>
          </div>
          <button type="button" class="ghost" @click="packages.splice(i, 1)">Remove entry</button>
        </div>
        <div class="grid-3">
          <div class="field"><label :for="`pk${i}`" class="small">All distributions</label><input :id="`pk${i}`" v-model="k.names" placeholder="e.g. curl htop" /></div>
          <div class="field"><label :for="`pkd${i}`" class="small">Debian and Ubuntu only</label><input :id="`pkd${i}`" v-model="k.debian" placeholder="e.g. vim" /></div>
          <div class="field"><label :for="`pkf${i}`" class="small">Fedora and RHEL only</label><input :id="`pkf${i}`" v-model="k.fedora" placeholder="e.g. vim-enhanced" /></div>
        </div>
      </div>
      <button type="button" class="link-button" @click="packages.push({ action: 'install', names: '', debian: '', fedora: '' })">+ Add packages</button>
    </div>

    <div class="card">
      <h2>Files and processes</h2>
      <div class="grid-2" style="gap: 16px">
        <div class="field">
          <label for="pkill">Kill processes</label>
          <textarea id="pkill" v-model="killProcs" class="prose" style="min-height: 70px" placeholder="One process name per line, e.g. firefox" />
          <p class="help">Matched by exact name. A process that isn't running is not an error.</p>
        </div>
        <div class="field">
          <label for="pdel">Delete files or folders</label>
          <textarea id="pdel" v-model="deleteFiles" class="mono" style="min-height: 70px" placeholder="One absolute path per line" />
          <p class="help">Folders are deleted with everything in them.</p>
        </div>
      </div>
      <div class="field" style="margin-bottom: 0">
        <label for="pcmd">Run command</label>
        <input id="pcmd" v-model="command" class="mono" placeholder="e.g. systemctl restart cups" />
        <p class="help">Runs as root with <code>/bin/sh</code>, for up to 10 minutes.</p>
      </div>
    </div>

    <div class="card">
      <h2>Maintenance</h2>
      <label class="check"><input v-model="updateInventory" type="checkbox" /><span>Update inventory<span class="help">Collects a full inventory and runs the extension attribute scripts at the end of the run.</span></span></label>
    </div>

    <div v-if="!isNew" class="card table-wrap">
      <div class="row" style="justify-content: space-between">
        <h2 style="margin: 0">Logs</h2>
        <button type="button" :disabled="busy" @click="flushing = true">Flush all logs</button>
      </div>
      <p class="muted small">In scope on {{ deviceCount }} device{{ deviceCount === 1 ? '' : 's' }}. Newest runs first.</p>
      <RunLog :runs="runs" :device-name="hostname" show-device />
    </div>
  </template>

  <div v-if="!isNew && !loading" class="danger-zone">
    <button class="danger" @click="deleting = true">Delete policy</button>
  </div>
  <ConfirmDialog v-if="deleting" :title="`Delete ${name}?`" confirm-label="Delete" danger :busy="busy" @confirm="remove" @cancel="deleting = false">
    <p style="margin: 0">Devices stop running it. Whatever it already did on a device stays done.</p>
  </ConfirmDialog>
  <ConfirmDialog v-if="flushing" :title="`Flush logs for ${name}?`" confirm-label="Flush" :busy="busy" @confirm="flush" @cancel="flushing = false">
    <p style="margin: 0">The run history is cleared on every device, so a policy that ran once runs again at its next trigger.</p>
  </ConfirmDialog>
</template>

<style scoped>
.payload { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin-bottom: 10px; }
.grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px 12px; margin-top: 8px; }
.grid-3 .field { margin-bottom: 0; }
.days { display: flex; flex-wrap: wrap; gap: 4px 14px; }
.days .check { margin: 0; }
@media (max-width: 720px) { .grid-3 { grid-template-columns: 1fr; } }
</style>
