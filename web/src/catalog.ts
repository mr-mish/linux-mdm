import { ref } from 'vue'
import { api, type Catalog, type CatalogDomain, type CatalogField } from './api'

// The restriction catalog, loaded once per session.
const catalog = ref<Catalog | null>(null)
let loading: Promise<Catalog> | null = null

export function useCatalog() {
  if (!loading) {
    loading = api.catalog().then((c) => (catalog.value = c))
    loading.catch(() => (loading = null))
  }
  return { catalog, ready: loading }
}

export function domainInfo(domain: string): CatalogDomain | undefined {
  return catalog.value?.domains.find((d) => d.domain === domain)
}

export function domainTitle(domain: string): string {
  return domainInfo(domain)?.title ?? domain
}

// fieldProblem returns why a value isn't valid, for inline hints. The
// server checks again on save.
export function fieldProblem(f: CatalogField, v: unknown): string {
  if (v === undefined || v === null || v === '') return f.required ? 'Required' : ''
  if (f.type === 'int') {
    if (typeof v !== 'number' || !Number.isInteger(v)) return 'Enter a whole number'
    if (f.min !== undefined && v < f.min) return `At least ${f.min}`
    if (f.max !== undefined && v > f.max) return `At most ${f.max}`
  }
  if (f.type === 'rows' && Array.isArray(v)) {
    for (const [i, row] of v.entries()) {
      for (const sub of f.fields ?? []) {
        const p = fieldProblem(sub, (row as Record<string, unknown>)?.[sub.key])
        if (p) return `Entry ${i + 1}, ${sub.label}: ${p}`
      }
    }
  }
  if ((f.type === 'string' || f.type === 'list') && f.pattern) {
    const re = new RegExp(`^(?:${f.pattern})$`)
    const items = Array.isArray(v) ? v : [v]
    const bad = items.find((x) => typeof x === 'string' && !re.test(x))
    if (bad !== undefined) return `"${bad}" is not valid${f.pattern_help ? `: ${f.pattern_help}` : ''}`
  }
  return ''
}

// clone deep-copies JSON values.
export function clone<T>(v: T): T {
  return v === undefined ? v : JSON.parse(JSON.stringify(v))
}
