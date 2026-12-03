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
