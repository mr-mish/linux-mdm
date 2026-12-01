import { onMounted, onUnmounted, ref } from 'vue'

// usePoll runs load now and every ms milliseconds while the view is open
// and the tab is visible. error holds the last failure.
export function usePoll(load: () => Promise<void>, ms = 3000) {
  const error = ref('')
  const loading = ref(true)
  let timer: number | undefined
  let stopped = false

  async function tick() {
    if (stopped) return
    if (document.visibilityState === 'visible') {
      try {
        await load()
        error.value = ''
      } catch (e) {
        error.value = e instanceof Error ? e.message : String(e)
      } finally {
        loading.value = false
      }
    }
    timer = window.setTimeout(tick, ms)
  }

  onMounted(tick)
  onUnmounted(() => {
    stopped = true
    window.clearTimeout(timer)
  })
  return { error, loading, refresh: load }
}
