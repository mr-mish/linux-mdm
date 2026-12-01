<script setup lang="ts">
defineProps<{ title: string; confirmLabel: string; danger?: boolean; busy?: boolean }>()
const emit = defineEmits<{ confirm: []; cancel: [] }>()
</script>

<template>
  <div class="modal-back" @click.self="emit('cancel')">
    <div class="modal" role="dialog" aria-modal="true">
      <h2>{{ title }}</h2>
      <slot />
      <div class="foot">
        <button @click="emit('cancel')">Cancel</button>
        <button :class="danger ? 'danger solid' : 'primary'" :disabled="busy" @click="emit('confirm')">{{ confirmLabel }}</button>
      </div>
    </div>
  </div>
</template>
