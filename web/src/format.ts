export function ago(iso?: string | null): string {
  if (!iso) return 'never'
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 10) return 'just now'
  if (s < 60) return `${Math.floor(s)}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

export function when(iso?: string | null): string {
  if (!iso) return ''
  return new Date(iso).toLocaleString()
}

export function show(v: unknown): string {
  if (typeof v === 'string') return v
  return JSON.stringify(v)
}

export const states = ['applied', 'drifted', 'failed', 'unsupported', 'pending'] as const
