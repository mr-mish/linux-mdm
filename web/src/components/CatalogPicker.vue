<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Catalog } from '../api'

const props = defineProps<{ catalog: Catalog; added: string[] }>()
const emit = defineEmits<{ pick: [string]; close: [] }>()

const q = ref('')
const groups = computed(() =>
  props.catalog.categories
    .map((c) => ({
      category: c,
      domains: props.catalog.domains.filter(
        (d) => d.category === c && (!q.value || `${d.title} ${d.summary} ${d.domain} ${d.fields.map((f) => f.label).join(' ')}`.toLowerCase().includes(q.value.toLowerCase())),
      ),
    }))
    .filter((g) => g.domains.length),
)
</script>

<template>
  <div class="modal-back" @click.self="emit('close')">
    <div class="modal picker" role="dialog" aria-modal="true" aria-labelledby="picker-title">
      <div class="page-head" style="margin-bottom: 12px">
        <h2 id="picker-title" style="margin: 0">Add a restriction</h2>
        <button type="button" aria-label="Close" @click="emit('close')">×</button>
      </div>
      <input v-model="q" placeholder="Search, e.g. USB, password, banner" aria-label="Search restrictions" autofocus />
      <div class="picker-list">
        <div v-for="g in groups" :key="g.category">
          <h3>{{ g.category }}</h3>
          <button v-for="d in g.domains" :key="d.domain" type="button" class="pick" :disabled="added.includes(d.domain)" @click="emit('pick', d.domain)">
            <strong>{{ d.title }}</strong>
            <span v-if="added.includes(d.domain)" class="badge ok" style="margin-left: 6px">Added</span>
            <span class="muted">{{ d.summary }}</span>
          </button>
        </div>
        <p v-if="!groups.length" class="empty">Nothing matches “{{ q }}”.</p>
      </div>
    </div>
  </div>
</template>
