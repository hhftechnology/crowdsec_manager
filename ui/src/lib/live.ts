import { type QueryClient, useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'
import { session, useSession } from './session'

// One stream for the whole page. An event says what changed, never the data, so the matching lists are
// loaded again: [kind, site] for one site and [kind, 'all'] for all sites together. Nothing polls.
let source: EventSource | null = null
let users = 0
let refused = false
/** How long to wait before opening a stream again that broke while the session still counted. */
const pause = 5_000

/** {kind, site} from one line of the stream, or nothing when it is not an event. */
const read = (text: string): { kind: string; site?: string } | undefined => {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    return undefined
  }
  if (typeof v !== 'object' || v === null || !('kind' in v) || typeof v.kind !== 'string') return undefined
  return { kind: v.kind, site: 'site' in v && typeof v.site === 'string' ? v.site : undefined }
}

const start = (client: QueryClient) => {
  const s = new EventSource('/api/v1/events')
  s.onmessage = (e: MessageEvent<string>) => {
    const event = read(e.data)
    if (event?.kind === 'reload') void client.invalidateQueries()
    else if (event?.site) {
      void client.invalidateQueries({ queryKey: [event.kind, event.site] })
      void client.invalidateQueries({ queryKey: [event.kind, 'all'] })
    }
  }
  // The browser tries again by itself after a break. It gives up only when the server refused, as with a
  // 401: then the stream stays closed, and one call finds out whether the session has ended.
  s.onerror = () => {
    if (s.readyState !== EventSource.CLOSED || refused) return
    refused = true
    s.close()
    if (source === s) source = null
    // A 401 signs out through the client. Any other answer, as while the server restarts, means the
    // session still counts: open the stream again after a pause, and load everything, as events were missed.
    void session.check().then(() => {
      if (session.get().state !== 'signed-in') return
      setTimeout(() => {
        refused = false
        if (users === 0 || source || session.get().state !== 'signed-in') return
        source = start(client)
        void client.invalidateQueries()
      }, pause)
    })
  }
  return s
}

const stop = () => {
  source?.close()
  source = null
}

session.subscribe(() => {
  if (session.get().state === 'signed-in') refused = false
  else stop()
})

/** Keeps the page up to date while any part of it uses this. */
export function useLive(): void {
  const client = useQueryClient()
  const signedIn = useSession().state === 'signed-in'
  useEffect(() => {
    if (!signedIn) return undefined
    users++
    if (!source && !refused) source = start(client)
    return () => {
      if (--users === 0) stop()
    }
  }, [client, signedIn])
}
