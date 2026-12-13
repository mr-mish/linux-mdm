<script setup lang="ts">
import { computed, ref } from 'vue'
import type { AuditEntry } from '../api'
import { actorText, describe, detailText } from '../lifecycle'
import { ago, when } from '../format'

const props = defineProps<{ events: AuditEntry[]; title?: string }>()
const all = ref(false)
const shown = computed(() => (all.value ? props.events : props.events.slice(0, 12)))
</script>

<template>
  <div class="card">
    <h2>{{ title ?? 'History' }}</h2>
    <ol v-if="events.length" class="timeline">
      <li v-for="(e, i) in shown" :key="i">
        <div><strong>{{ describe(e) }}</strong> <span class="muted small">by {{ actorText(e.actor) }}</span></div>
        <div v-if="detailText(e)" class="muted small" style="overflow-wrap: anywhere">{{ detailText(e) }}</div>
        <div class="muted small" :title="when(e.at)">{{ ago(e.at) }}</div>
      </li>
    </ol>
    <p v-else class="empty" style="margin: 0">Nothing recorded yet.</p>
    <button v-if="events.length > 12 && !all" class="link-button" style="padding: 0" @click="all = true">Show all {{ events.length }}</button>
  </div>
</template>

<style scoped>
.timeline { list-style: none; margin: 0 0 6px; padding: 0 0 0 14px; border-left: 2px solid var(--border); }
.timeline li { position: relative; padding: 0 0 12px 8px; }
.timeline li::before { content: ''; position: absolute; left: -20px; top: 6px; width: 8px; height: 8px; border-radius: 50%; background: var(--accent); }
</style>
