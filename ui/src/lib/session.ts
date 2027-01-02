import { useSyncExternalStore } from 'react'

export type Role = 'viewer' | 'operator' | 'admin'
export type Person = { name: string; role: Role }
export type Session = { state: 'unknown' } | { state: 'signed-in'; person: Person } | { state: 'signed-out' }

// Who is signed in. One value for the whole page, so that the first 401 of any call is seen by all.
let now: Session = { state: 'unknown' }
const listeners = new Set<() => void>()
const set = (next: Session) => {
  now = next
  for (const l of listeners) l()
}

export const session = {
  get: (): Session => now,
  subscribe(listener: () => void) {
    listeners.add(listener)
    return () => { listeners.delete(listener) }
  },
  signedIn: (person: Person) => set({ state: 'signed-in', person }),
  /** Called once for the first 401. Later ones change nothing, so sign-in is shown once. */
  signedOut() {
    if (now.state !== 'signed-out') set({ state: 'signed-out' })
  },
  /** Back to not knowing, as at the start of the page. */
  reset: () => set({ state: 'unknown' }),
  /** Asks the server once whether this session still counts. A 401 signs out through the client. */
  async check() {
    const { api } = await import('@/api/client')
    await api.GET('/system/version').catch(() => undefined)
  },
}

export const useSession = () => useSyncExternalStore((l: () => void) => session.subscribe(l), () => session.get())
