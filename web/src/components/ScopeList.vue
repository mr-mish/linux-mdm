<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Device, Group } from '../api'

// ScopeList picks groups ("group:NAME") and devices (IDs) for a profile's
// targets or exclusions.
const props = defineProps<{ modelValue: string[]; groups: Group[]; devices: Device[]; label: string }>()
const emit = defineEmits<{ 'update:modelValue': [string[]] }>()

const filter = ref('')
const value = computed({
  get: () => props.modelValue,
  set: (v: string[]) => emit('update:modelValue', v),
})
const shownDevices = computed(() => {
  const q = filter.value.trim().toLowerCase()
  return props.devices.filter((d) => !q || d.hostname.toLowerCase().includes(q) || d.os_pretty_name.toLowerCase().includes(q))
})
</script>

<template>
  <div class="scope-list">
    <h3 class="small muted">Groups</h3>
    <div class="device-pick">
      <label v-for="g in groups" :key="g.name" class="check">
        <input v-model="value" type="checkbox" :value="`group:${g.name}`" :aria-label="`${label}: group ${g.name}`" />
        <span>{{ g.name }} <span class="muted small">{{ g.smart ? 'smart' : 'static' }} · {{ g.members.length }} device{{ g.members.length === 1 ? '' : 's' }}</span></span>
      </label>
      <p v-if="!groups.length" class="muted small">No groups yet. <RouterLink to="/groups">Create one</RouterLink>.</p>
    </div>
    <h3 class="small muted">Devices</h3>
    <input v-if="devices.length > 8" v-model="filter" placeholder="Filter by hostname or OS" style="margin-bottom: 8px; max-width: 320px" />
    <div class="device-pick">
      <label v-for="d in shownDevices" :key="d.id" class="check">
        <input v-model="value" type="checkbox" :value="d.id" :aria-label="`${label}: ${d.hostname}`" />
        <span>{{ d.hostname }} <span class="muted small">{{ d.os_pretty_name }} · {{ d.arch }}</span></span>
      </label>
      <p v-if="!devices.length" class="muted small">No enrolled devices yet.</p>
    </div>
  </div>
</template>

<style scoped>
.scope-list h3 { margin: 12px 0 6px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.03em; }
</style>
