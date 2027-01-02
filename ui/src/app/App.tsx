import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Suspense, lazy, useEffect } from 'react'
import { Redirect, useLocation } from 'wouter'
import { api } from '@/api/client'
import { Banner } from '@/components/Banner'
import { Button } from '@/components/Button'
import { Skeleton } from '@/components/Skeleton'
import { session, useSession } from '@/lib/session'
import { Frame } from '@/parts/Frame'
// Each of the three is its own file, so sign-in does not wait for the menu, and the menu not for setup.
const Shell = lazy(() => import('./Shell').then((m) => ({ default: m.Shell })))
const SignIn = lazy(() => import('@/pages/session/SignIn').then((m) => ({ default: m.SignIn })))
const Setup = lazy(() => import('@/pages/session/Setup').then((m) => ({ default: m.Setup })))

const outside = new Set(['/', '/setup', '/sign-in'])

/** Asks the server once, at the start: setup, sign-in or the app. A 401 signs out through the client. */
const useStart = (enabled: boolean) => useQuery({
  queryKey: ['session', 'all', 'start'],
  enabled,
  retry: false,
  staleTime: Infinity,
  queryFn: async () => {
    const setup = await api.GET('/setup')
    if (!setup.data) throw new Error('no answer')
    if (setup.data.needed) return setup.data.reset ? ('reset' as const) : ('setup' as const)
    const me = await api.GET('/me')
    if (me.data) {
      session.signedIn(me.data)
      return 'in' as const
    }
    if (me.response.status === 401) return 'out' as const
    throw new Error('no answer')
  },
})

/** Setup while a setup code is live, sign-in while nobody is signed in, and the app otherwise. */
function Choose() {
  const now = useSession()
  const [path] = useLocation()
  const start = useStart(now.state === 'unknown')
  const client = useQueryClient()
  // What the last person saw is not kept for the next one. The start answer stays, so sign-in shows.
  useEffect(() => {
    if (now.state === 'signed-out') client.removeQueries({ predicate: (q) => q.queryKey[0] !== 'session' })
  }, [now.state, client])

  if (now.state === 'signed-in') return outside.has(path) ? <Redirect to="/all/home" replace /> : <Shell />
  const setup = start.data === 'setup' || start.data === 'reset'
  if (now.state === 'signed-out' || start.data === 'out' || (setup && path === '/sign-in')) return <SignIn />
  if (setup) return path === '/setup' ? <Setup reset={start.data === 'reset'} /> : <Redirect to="/setup" replace />
  return <Waiting failed={start.isError} retry={() => void start.refetch()} />
}

function Waiting({ failed = false, retry }: { failed?: boolean; retry?: () => void }) {
  return (
    <Frame>
      {failed
        ? <Banner type="danger" title="The manager did not answer" action={<Button className="hit" appearance="secondary" size="small" onClick={retry}>Try again</Button>}>It may still be starting. Nothing was changed.</Banner>
        : <Skeleton className="h-48 w-full" aria-label="Loading" />}
    </Frame>
  )
}

export function App() {
  return <Suspense fallback={<Waiting />}><Choose /></Suspense>
}
