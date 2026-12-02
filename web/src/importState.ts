import { ref } from 'vue'
import type { ProfileFile } from './api'

// A profile file uploaded on the Profiles page, waiting for the editor.
export const pendingImport = ref<{ file: ProfileFile; filename: string } | null>(null)

export function readFile(f: File): Promise<string> {
  return f.text()
}

export function download(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/yaml' }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
