<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Group } from '../api'
import { usePoll } from '../poll'
import { ago } from '../format'

const router = useRouter()
const groups = ref<Group[]>([])
const { error, loading } = usePoll(async () => {
  groups.value = await api.groups()
}, 5000)

const smart = computed(() => groups.value.filter((g) => g.smart))
const fixed = computed(() => groups.value.filter((g) => !g.smart))

function open(g: Group) {
  router.push(`/groups/edit/${encodeURIComponent(g.name)}`)
}
</script>

<template>
  <div class="page-head">
    <h1>Groups</h1>
    <div class="actions">
      <button @click="router.push('/groups/new?type=static')">New static group</button>
      <button class="primary" @click="router.push('/groups/new?type=smart')">New smart group</button>
    </div>
  </div>
  <p class="muted" style="margin-top: -6px">Smart groups follow inventory: devices join and leave as what they report changes. Static groups hold the devices you pick. Profiles can target or exclude either kind.</p>
  <div v-if="error" class="error">{{ error }}</div>

  <div v-for="[title, list] in ([['Smart groups', smart], ['Static groups', fixed]] as const)" :key="title" class="card table-wrap" style="padding: 4px 6px">
    <h2 style="padding: 10px 10px 0">{{ title }}</h2>
    <table>
      <thead><tr><th>Name</th><th>Devices</th><th>Used by</th><th>Updated</th></tr></thead>
      <tbody>
        <tr v-for="g in list" :key="g.name" class="clickable" tabindex="0" @click="open(g)" @keydown.enter="open(g)">
          <td><strong>{{ g.name }}</strong><div v-if="g.description" class="muted small">{{ g.description }}</div></td>
          <td>{{ g.members.length }}</td>
          <td>{{ g.used_by?.length ? g.used_by.join(', ') : '—' }}</td>
          <td>{{ ago(g.updated_at) }}</td>
        </tr>
        <tr v-if="!list.length && !loading"><td colspan="4" class="empty">None yet.</td></tr>
      </tbody>
    </table>
  </div>
</template>
