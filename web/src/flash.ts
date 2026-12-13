// A message carried across one navigation: editors remount when a new
// item is saved and its URL changes, and the "Saved" notice must survive.
let pending = ''

export function setFlash(message: string) {
  pending = message
}

export function takeFlash(): string {
  const m = pending
  pending = ''
  return m
}

// An invite link made with a new user, shown once on the user's page.
let pendingInvite: import('./api').Invite | null = null

export function setFlashInvite(i: import('./api').Invite | null) {
  pendingInvite = i
}

export function takeFlashInvite() {
  const i = pendingInvite
  pendingInvite = null
  return i
}
