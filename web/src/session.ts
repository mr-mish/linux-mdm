import { computed, ref } from 'vue'
import type { Principal, Role } from './api'

// Who is signed in, for showing or hiding what their role allows. The
// server checks every request; this only keeps the console tidy.
export const principal = ref<Principal | null>(null)

const rank: Record<Role, number> = { '': 0, viewer: 1, operator: 2, admin: 3 }

export function can(role: Role): boolean {
  return rank[principal.value?.role ?? ''] >= rank[role]
}

export const isAdmin = computed(() => can('admin'))
export const canEdit = computed(() => can('operator'))

export const roleNames: Record<Role, string> = {
  '': 'No console access',
  viewer: 'Viewer',
  operator: 'Operator',
  admin: 'Admin',
}

export const roleHelp: Record<Role, string> = {
  '': 'Can own devices but cannot sign in to the console.',
  viewer: 'Sees everything, changes nothing.',
  operator: 'Changes devices, profiles, policies, scripts and groups, and runs remote actions.',
  admin: 'Everything operators do, plus users, Okta SCIM and server settings.',
}

// The token of an invite link (#/invite/<token>) the console was opened
// with. main.ts reads it before the router replaces the address.
export const inviteToken = ref<string | null>(null)
