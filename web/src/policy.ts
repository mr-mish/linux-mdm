import type { Frequency, Trigger } from './api'

export const triggerNames: Record<Trigger, string> = {
  check_in: 'Recurring check-in',
  startup: 'Startup',
  login: 'Login',
  network: 'Network change',
  enrollment: 'Enrollment complete',
  custom: 'Custom event',
}

export const triggerHelp: Record<Trigger, string> = {
  check_in: 'On the check-in timer (every 15 minutes by default).',
  startup: 'After the computer boots.',
  login: 'When a user logs in to a desktop or SSH session.',
  network: 'When an IP address appears or goes away.',
  enrollment: 'Once, within a day of the device enrolling.',
  custom: 'When someone runs mdm-agent policy --event NAME on the device.',
}

export const frequencyNames: Record<Frequency, string> = {
  once_per_computer: 'Once per computer',
  once_per_user_per_computer: 'Once per user per computer',
  once_per_user: 'Once per user',
  daily: 'Once every day',
  weekly: 'Once every week',
  monthly: 'Once every month',
  ongoing: 'Ongoing (every time)',
}

export const triggerOrder = Object.keys(triggerNames) as Trigger[]
export const frequencyOrder = Object.keys(frequencyNames) as Frequency[]

// argName is how a script refers to parameter n: $4, or ${10} past nine.
export const argName = (n: number) => (n > 9 ? '${' + n + '}' : '$' + n)

export function triggerList(ts: Trigger[], event?: string): string {
  if (!ts.length) return 'Self Service only'
  return ts.map((t) => (t === 'custom' && event ? `event "${event}"` : triggerNames[t] ?? t)).join(', ')
}

// runTriggerName names what started a run, including Self Service.
export const runTriggerName = (t: string): string => (t === 'self_service' ? 'Self Service' : ((triggerNames as Record<string, string>)[t] ?? t))
