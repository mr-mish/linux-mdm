<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{ state: string; count?: number }>()

const tone: Record<string, string> = {
  applied: 'ok', succeeded: 'ok', online: 'ok',
  drifted: 'warn', conflict: 'warn', sent: 'info', pending: 'info',
  failed: 'bad', revoked: 'bad', retired: 'idle',
  unsupported: 'idle', cancelled: 'idle', offline: 'idle',
  enrolled: 'ok', active: 'ok', prestaged: 'info', invited: 'info',
  inactive: 'warn', suspended: 'warn', 'needs review': 'warn',
  lost: 'bad', deprovisioned: 'idle', replaced: 'idle',
}
const cls = computed(() => tone[props.state] ?? 'idle')
</script>

<template>
  <span class="badge" :class="cls">
    <template v-if="count !== undefined">{{ count }}</template>
    {{ state }}
  </span>
</template>
