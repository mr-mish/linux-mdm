<script setup lang="ts">
import { computed } from 'vue'
import type { SelfService } from '../api'

// Offer a policy or profile in Self Service. Emits undefined when it is
// not offered.
const props = defineProps<{ modelValue?: SelfService; kind: 'policy' | 'profile'; fallbackName: string }>()
const emit = defineEmits<{ 'update:modelValue': [SelfService | undefined] }>()

const on = computed(() => !!props.modelValue)
function toggle(v: boolean) {
  emit('update:modelValue', v ? { name: '', description: '', category: '', button: '' } : undefined)
}
function set(k: keyof SelfService, v: string) {
  emit('update:modelValue', { ...(props.modelValue ?? {}), [k]: v })
}
</script>

<template>
  <div class="card">
    <h2>Self Service</h2>
    <label class="check">
      <input type="checkbox" :checked="on" @change="toggle(($event.target as HTMLInputElement).checked)" />
      <span>
        Make it available in Self Service
        <span class="help" v-if="kind === 'policy'">Users in scope can run it themselves, as often as they like, from Self Service in their applications menu or with <code>mdm-agent self-service</code>. Triggers become optional.</span>
        <span class="help" v-else>Devices in scope don't get it until their user installs it from Self Service, and the user can remove it again.</span>
      </span>
    </label>
    <div v-if="modelValue" class="grid-2" style="gap: 12px 16px; margin-top: 12px">
      <div class="field">
        <label :for="`ssname-${kind}`">Display name</label>
        <input :id="`ssname-${kind}`" :value="modelValue.name" :placeholder="fallbackName || 'Shown to users'" @input="set('name', ($event.target as HTMLInputElement).value)" />
      </div>
      <div class="field">
        <label :for="`sscat-${kind}`">Category</label>
        <input :id="`sscat-${kind}`" :value="modelValue.category" placeholder="e.g. Printing" @input="set('category', ($event.target as HTMLInputElement).value)" />
      </div>
      <div class="field" style="grid-column: 1 / -1">
        <label :for="`ssdesc-${kind}`">Description</label>
        <textarea :id="`ssdesc-${kind}`" class="prose" style="min-height: 60px" :value="modelValue.description" placeholder="What it does, in the user's words" @input="set('description', ($event.target as HTMLTextAreaElement).value)" />
      </div>
      <div class="field" style="margin-bottom: 0">
        <label :for="`ssbtn-${kind}`">Button</label>
        <input :id="`ssbtn-${kind}`" :value="modelValue.button" :placeholder="kind === 'policy' ? 'Run' : 'Install'" @input="set('button', ($event.target as HTMLInputElement).value)" />
      </div>
    </div>
  </div>
</template>
