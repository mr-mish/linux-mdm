// Words for lifecycle states and timeline events.
import type { AuditEntry } from './api'

export const ownershipNames: Record<string, string> = { company: 'Company', personal: 'Personal (BYOD)', shared: 'Shared' }

export const offboardingNames: Record<string, string> = {
  none: 'Do nothing',
  flag: 'Flag the devices for review',
  lost_mode: 'Put the devices in Lost mode',
  retire: 'Retire the devices',
}

const actionWords: Record<string, string> = {
  lock: 'Lock', reenroll: 'Re-enroll', retire: 'Retire', update_agent: 'Agent update',
  lost_mode: 'Lost mode', clear_lost_mode: 'Lost mode off',
}

const events: Record<string, string> = {
  'device.enrolled': 'Enrolled',
  'device.reenrolled': 'Re-enrolled; took over the earlier record',
  'device.replaced': 'Replaced by a new enrollment of the same machine',
  'device.duplicate_machine_id': 'Another online record has the same machine ID (cloned VM?)',
  'device.prestage_claimed': 'Matched a pre-stage record',
  'device.user_assigned': 'User changed',
  'device.details_changed': 'Ownership or asset tag changed',
  'device.review_cleared': 'Review marked done',
  'device.revoked': 'Revoked',
  'device.deleted': 'Record deleted',
  'device.offboarding.flag': 'Flagged for review: its user was deprovisioned',
  'device.offboarding.lost_mode': 'Lost mode by the offboarding rule',
  'device.offboarding.retire': 'Retired by the offboarding rule',
  'user.created': 'Created',
  'user.updated': 'Details changed',
  'user.deleted': 'Deleted',
  'user.restored': 'Restored by the identity provider',
  'user.invite_created': 'Invite link made',
  'user.invite_accepted': 'Accepted the invite',
  'user.password_set': 'Password set by an admin',
  'user.password_changed': 'Changed their password',
  'user.signed_in': 'Signed in to the console',
  'user.sign_in_failed': 'Failed sign-in',
  'user.invited': 'Invited',
  'user.active': 'Active',
  'user.reactivated': 'Reactivated',
  'user.suspended': 'Suspended',
  'user.deprovisioned': 'Deprovisioned',
  'prestage.claimed': 'Pre-stage record claimed',
}

// describe turns an audit entry into a short sentence.
export function describe(e: AuditEntry): string {
  if (events[e.action]) return events[e.action]
  const m = e.action.match(/^device\.action\.([a-z_]+?)(?:\.(succeeded|failed|cancelled))?$/)
  if (m) {
    const what = actionWords[m[1]] ?? m[1]
    return m[2] ? `${what} ${m[2]}` : `${what} requested`
  }
  return e.action
}

// detailText picks the readable parts of an entry's detail.
export function detailText(e: AuditEntry): string {
  const d = e.detail as Record<string, unknown> | undefined
  if (!d || typeof d !== 'object') return ''
  const parts: string[] = []
  const add = (label: string, v: unknown) => {
    if (v !== undefined && v !== null && v !== '') parts.push(label ? `${label}: ${v}` : String(v))
  }
  if (e.action === 'device.user_assigned') {
    add('from', d.previous_user_name || (d.previous_user_id ? d.previous_user_id : 'nobody'))
    add('to', d.user_name || (d.user_id ? d.user_id : 'nobody'))
    return parts.join(', ')
  }
  add('', d.reason)
  add('', d.message)
  add('phone', d.phone)
  add('detail', d.detail)
  add('user', d.user_name)
  add('ownership', d.ownership)
  add('asset tag', d.asset_tag)
  add('replaced by', d.replaced_by)
  add('previous record', d.previous_id)
  add('hostname', d.hostname)
  return parts.join(' · ')
}

// actorText makes the audit actor readable.
export function actorText(a: string): string {
  if (a.startsWith('device:')) return 'the device'
  if (a === 'system:offboarding') return 'offboarding rule'
  if (a === 'system:auto-assign') return 'auto-assign'
  if (a.startsWith('scim')) return 'Okta (SCIM)'
  return a
}
