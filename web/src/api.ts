// Typed client for the mdm-server admin API.

export type DeclState = 'applied' | 'drifted' | 'failed' | 'unsupported' | 'pending' | 'conflict'

export interface Device {
  id: string
  tenant_id: string
  hostname: string
  os_id: string
  os_version: string
  os_pretty_name: string
  kernel: string
  arch: string
  agent_version: string
  cert_serial: string
  enrolled_at: string
  last_seen_at?: string | null
  revoked_at?: string | null
  retired_at?: string | null
  online: boolean
  compliance?: Partial<Record<DeclState, number>>
  // The server has a newer agent version for this device.
  agent_outdated?: boolean
  // Outdated, but too old to update itself: rerun install.sh once.
  agent_manual_update?: boolean
}

export interface DeclarationView {
  identifier: string
  domain: string
  profile: string
  enforcement: string
  version: number
  state: DeclState
  reason?: string
  reported_version?: number
  updated_at?: string
}

export interface StatusItem {
  key: string
  value: unknown
  updated_at: string
}

export interface DeviceStatus {
  device: Device
  declarations: DeclarationView[]
  items: StatusItem[]
  groups: string[]
  policies?: DevicePolicy[]
  self_service?: SelfServiceProfile[]
}

export interface Command {
  id: string
  device_id: string
  action: 'lock' | 'reenroll' | 'retire' | 'update_agent'
  // The agent version an update_agent command installs.
  version?: string
  state: 'pending' | 'sent' | 'succeeded' | 'failed' | 'cancelled'
  detail?: string
  created_at: string
  updated_at: string
}

export interface AgentPackage {
  name: string
  format: 'deb' | 'rpm'
  arch: string
  sha256: string
  size: number
}

export interface Versions {
  server_version: string
  agent: { version: string; packages: AgentPackage[] }
  auto_update: boolean
  // Active devices by agent version.
  devices: Record<string, number>
  outdated: number
  // Outdated agents too old to update themselves.
  manual: number
}

export interface Declaration {
  identifier: string
  type: string
  version: number
  server_token?: string
  payload: { domain: string; settings: unknown }
}

export interface Profile {
  name: string
  enforcement: 'report' | 'remediate'
  declarations: Declaration[]
  targets: string[]
  exclusions?: string[]
  self_service?: SelfService
  updated_at: string
}

// A smart group criterion row, as Jamf Pro lays them out.
export interface Criterion {
  and_or?: 'and' | 'or'
  open?: boolean
  field: string
  operator: string
  value: string
  close?: boolean
}

export interface Group {
  name: string
  description: string
  smart: boolean
  criteria: Criterion[]
  members: string[]
  updated_at: string
  used_by?: string[]
}

export interface InventoryField {
  key: string
  type: 'string' | 'integer' | 'date' | 'boolean'
  operators: string[]
  values?: string[]
  attribute?: boolean
}

export interface Attribute {
  name: string
  description: string
  data_type: 'string' | 'integer' | 'date'
  input_type: 'script' | 'text' | 'popup'
  script?: string
  choices?: string[]
  enabled: boolean
  updated_at: string
}

export interface Script {
  name: string
  category: string
  notes: string
  body: string
  parameters: string[] | null
  timeout_seconds: number
  os_ids: string[] | null
  updated_at: string
}

export type Trigger = 'check_in' | 'startup' | 'login' | 'network' | 'enrollment' | 'custom'
export type Frequency =
  | 'once_per_computer'
  | 'once_per_user_per_computer'
  | 'once_per_user'
  | 'daily'
  | 'weekly'
  | 'monthly'
  | 'ongoing'

export interface PolicyPackages {
  action: 'install' | 'remove'
  names: string[] | null
  by_family?: Record<string, string[]>
}

export interface PolicyScriptRef {
  name: string
  priority: 'before' | 'after' | 'reboot'
  parameters?: string[]
}

export interface PolicyFiles {
  command?: string
  delete_files?: string[]
  kill_processes?: string[]
}

export interface PolicySpec {
  packages?: PolicyPackages[]
  scripts?: PolicyScriptRef[]
  files?: PolicyFiles
  maintenance?: { update_inventory?: boolean }
}

export interface SelfService {
  name?: string
  description?: string
  category?: string
  button?: string
}

export interface SelfServiceProfile extends SelfService {
  profile: string
  installed?: boolean
}

export interface PolicyUserInteraction {
  message?: string
  defer_hours?: number
  finish_message?: string
}

export interface PolicyRetry {
  attempts: number
  on: 'check_in' | 'trigger'
}

// PolicyLimits restrict when and where a policy runs, in device time.
export interface PolicyLimits {
  days?: string[]
  start?: string
  end?: string
  wired_only?: boolean
  networks?: string[]
  active_from?: string
  active_until?: string
}

export interface Policy {
  name: string
  enabled: boolean
  category: string
  triggers: Trigger[]
  custom_event: string
  frequency: Frequency
  targets: string[]
  exclusions: string[]
  spec: PolicySpec
  retry?: PolicyRetry
  limits?: PolicyLimits
  self_service?: SelfService
  user_interaction?: PolicyUserInteraction
  version: number
  updated_at: string
  devices: number
}

export interface PolicyRequest extends PolicySpec {
  enabled: boolean
  category: string
  triggers: Trigger[]
  custom_event: string
  frequency: Frequency
  targets: string[]
  exclusions: string[]
  retry?: PolicyRetry
  limits?: PolicyLimits
  self_service?: SelfService
  user_interaction?: PolicyUserInteraction
}

export interface PolicyRun {
  id: number
  device_id: string
  policy: string
  version: number
  trigger: Trigger
  user?: string
  status: 'succeeded' | 'failed'
  output: string
  started_at: string
  finished_at: string
}

export interface DevicePolicy {
  name: string
  version: number
  triggers: Trigger[]
  custom_event?: string
  frequency: Frequency
  last_run?: PolicyRun
}

export interface ConfigDeclaration {
  identifier?: string
  domain: string
  settings: unknown
}

export type FieldType = 'bool' | 'int' | 'string' | 'text' | 'list' | 'map' | 'object' | 'rows'

export interface CatalogField {
  key: string
  type: FieldType
  label: string
  help?: string
  tristate?: boolean
  min?: number
  max?: number
  unit?: string
  options?: { value: string; label: string }[]
  pattern?: string
  pattern_help?: string
  placeholder?: string
  suggestions?: string[]
  fields?: CatalogField[]
  required?: boolean
  advanced?: boolean
}

export interface CatalogDomain {
  domain: string
  title: string
  category: string
  summary: string
  platforms?: string
  on_retire?: string
  fields: CatalogField[]
  recommended: Record<string, unknown>
}

export interface Catalog {
  categories: string[]
  domains: CatalogDomain[]
}

// ProfileFile is a profile as the YAML file describes it.
export interface ProfileFile {
  name: string
  enforcement: string
  assign_to?: string[]
  declarations: ConfigDeclaration[]
  targets?: string[]
  exclude?: string[]
  exclusions?: string[]
  self_service?: SelfService
}

export interface AuditEntry {
  at: string
  actor: string
  action: string
  target: string
  detail?: unknown
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message)
  }
}

const TOKEN_KEY = 'linux-mdm-admin-token'

export function getToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY)
  } catch {
    return null
  }
}

export function setToken(t: string | null) {
  try {
    if (t) sessionStorage.setItem(TOKEN_KEY, t)
    else sessionStorage.removeItem(TOKEN_KEY)
  } catch {
    /* private mode: the token lives only for this page */
  }
  memoryToken = t
}

let memoryToken: string | null = getToken()

export const unauthorized = new EventTarget()

// Raw marks a request body that is sent as text (YAML), not JSON.
class Raw {
  constructor(public text: string) {}
}

async function send(method: string, path: string, body?: unknown, token = memoryToken): Promise<Response> {
  const isRaw = body instanceof Raw
  const res = await fetch(path, {
    method,
    headers: {
      Authorization: `Bearer ${token ?? ''}`,
      ...(body !== undefined ? { 'Content-Type': isRaw ? 'application/yaml' : 'application/json' } : {}),
    },
    body: body === undefined ? undefined : isRaw ? (body as Raw).text : JSON.stringify(body),
  })
  if (res.status === 401) {
    unauthorized.dispatchEvent(new Event('unauthorized'))
  }
  if (!res.ok) {
    let code = 'error'
    let message = res.statusText
    try {
      const e = await res.json()
      code = e.code ?? code
      message = e.message ?? message
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, code, message)
  }
  return res
}

async function call<T>(method: string, path: string, body?: unknown, token = memoryToken): Promise<T> {
  const res = await send(method, path, body, token)
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

async function text(method: string, path: string, body?: unknown): Promise<string> {
  return (await send(method, path, body)).text()
}

export const api = {
  check: (token: string) => call<Device[]>('GET', '/v1/admin/devices', undefined, token),
  devices: () => call<Device[]>('GET', '/v1/admin/devices'),
  deviceStatus: (id: string) => call<DeviceStatus>('GET', `/v1/admin/devices/${encodeURIComponent(id)}/status`),
  commands: (id: string) => call<Command[]>('GET', `/v1/admin/devices/${encodeURIComponent(id)}/commands`),
  action: (id: string, action: Command['action']) =>
    call<Command>('POST', `/v1/admin/devices/${encodeURIComponent(id)}/actions`, { action }),
  versions: () => call<Versions>('GET', '/v1/admin/versions'),
  setAutoUpdate: (on: boolean) => call<{ auto_update: boolean }>('PUT', '/v1/admin/settings/agent-updates', { auto_update: on }),
  updateAgents: () => call<{ queued: number; version: string }>('POST', '/v1/admin/agent-updates'),
  revoke: (id: string) => call<void>('POST', `/v1/admin/devices/${encodeURIComponent(id)}/revoke`),
  enrollmentToken: (label: string) =>
    call<{ enrollment: string; expires_at: string }>('POST', '/v1/admin/enrollment-tokens', { label }),
  profiles: () => call<Profile[]>('GET', '/v1/admin/profiles'),
  putProfile: (name: string, enforcement: string, declarations: ConfigDeclaration[], selfService?: SelfService) =>
    call<Profile>('PUT', `/v1/admin/profiles/${encodeURIComponent(name)}`, { enforcement, declarations, self_service: selfService }),
  deleteProfile: (name: string) => call<void>('DELETE', `/v1/admin/profiles/${encodeURIComponent(name)}`),
  assign: (name: string, targets: string[], exclusions: string[] = []) =>
    call<Profile>('PUT', `/v1/admin/profiles/${encodeURIComponent(name)}/assignments`, { targets, exclusions }),
  groups: () => call<Group[]>('GET', '/v1/admin/groups'),
  group: (name: string) => call<Group>('GET', `/v1/admin/groups/${encodeURIComponent(name)}`),
  putGroup: (name: string, g: { description: string; smart: boolean; criteria: Criterion[]; members: string[] }) =>
    call<Group>('PUT', `/v1/admin/groups/${encodeURIComponent(name)}`, g),
  deleteGroup: (name: string) => call<void>('DELETE', `/v1/admin/groups/${encodeURIComponent(name)}`),
  previewGroup: (criteria: Criterion[]) => call<{ members: string[] }>('POST', '/v1/admin/groups/preview', { criteria }),
  inventoryFields: () => call<InventoryField[]>('GET', '/v1/admin/inventory/fields'),
  attributes: () => call<Attribute[]>('GET', '/v1/admin/attributes'),
  putAttribute: (name: string, a: Omit<Attribute, 'name' | 'updated_at'>) =>
    call<Attribute>('PUT', `/v1/admin/attributes/${encodeURIComponent(name)}`, a),
  deleteAttribute: (name: string) => call<void>('DELETE', `/v1/admin/attributes/${encodeURIComponent(name)}`),
  setAttributeValue: (device: string, name: string, value: string) =>
    call<{ key: string; value: string }>('PUT', `/v1/admin/devices/${encodeURIComponent(device)}/attributes/${encodeURIComponent(name)}`, { value }),
  scripts: () => call<Script[]>('GET', '/v1/admin/scripts'),
  script: (name: string) => call<Script>('GET', `/v1/admin/scripts/${encodeURIComponent(name)}`),
  putScript: (name: string, sc: Omit<Script, 'name' | 'updated_at'>) =>
    call<Script>('PUT', `/v1/admin/scripts/${encodeURIComponent(name)}`, sc),
  deleteScript: (name: string) => call<void>('DELETE', `/v1/admin/scripts/${encodeURIComponent(name)}`),
  policies: () => call<Policy[]>('GET', '/v1/admin/policies'),
  policy: (name: string) => call<Policy>('GET', `/v1/admin/policies/${encodeURIComponent(name)}`),
  putPolicy: (name: string, p: PolicyRequest) => call<Policy>('PUT', `/v1/admin/policies/${encodeURIComponent(name)}`, p),
  deletePolicy: (name: string) => call<void>('DELETE', `/v1/admin/policies/${encodeURIComponent(name)}`),
  flushPolicy: (name: string, device = '') =>
    call<void>('POST', `/v1/admin/policies/${encodeURIComponent(name)}/flush`, { device }),
  policyRuns: (name: string, limit = 50) =>
    call<PolicyRun[]>('GET', `/v1/admin/policies/${encodeURIComponent(name)}/runs?limit=${limit}`),
  deviceRuns: (id: string, limit = 50) =>
    call<PolicyRun[]>('GET', `/v1/admin/devices/${encodeURIComponent(id)}/policy-runs?limit=${limit}`),
  audit: () => call<AuditEntry[]>('GET', '/v1/admin/audit'),
  catalog: () => call<Catalog>('GET', '/v1/admin/catalog'),
  parseYAML: (yaml: string) => call<ProfileFile>('POST', '/v1/admin/profiles/yaml/parse', new Raw(yaml)),
  renderYAML: (p: ProfileFile) => text('POST', '/v1/admin/profiles/yaml/render', p),
}
