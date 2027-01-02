import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { beforeEach, expect, test, vi } from 'vitest'
import { useLive } from './live'
import { session } from './session'

class FakeSource {
  static made: FakeSource[] = []
  static readonly CLOSED = 2
  readyState = 1
  onmessage: ((e: MessageEvent) => void) | null = null
  onerror: (() => void) | null = null
  closed = false
  constructor(public url: string, public init?: EventSourceInit) { FakeSource.made.push(this) }
  close() { this.closed = true; this.readyState = 2 }
  send(data: unknown) { this.onmessage?.(new MessageEvent('message', { data: JSON.stringify(data) })) }
}

beforeEach(() => {
  FakeSource.made = []
  vi.stubGlobal('EventSource', FakeSource)
  session.signedIn({ name: 'Maya', role: 'admin' })
})

const withClient = (client: QueryClient) => ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>

test('one stream for the whole page, however many parts listen', () => {
  const client = new QueryClient()
  const a = renderHook(() => useLive(), { wrapper: withClient(client) })
  const b = renderHook(() => useLive(), { wrapper: withClient(client) })
  expect(FakeSource.made).toHaveLength(1)
  expect(FakeSource.made[0]?.url).toBe('/api/v1/events')
  a.unmount()
  expect(FakeSource.made[0]?.closed).toBe(false)
  b.unmount()
  expect(FakeSource.made[0]?.closed).toBe(true)
})

test('an event marks only its own kind and site as old', () => {
  const client = new QueryClient()
  const spy = vi.spyOn(client, 'invalidateQueries')
  renderHook(() => useLive(), { wrapper: withClient(client) })
  FakeSource.made[0]?.send({ kind: 'bans', site: 'harbor' })
  expect(spy).toHaveBeenCalledWith({ queryKey: ['bans', 'harbor'] })
  expect(spy).toHaveBeenCalledWith({ queryKey: ['bans', 'all'] })
  FakeSource.made[0]?.send({ kind: 'site', site: 'office' })
  expect(spy).toHaveBeenCalledWith({ queryKey: ['site', 'office'] })
})

test('reload marks everything as old', () => {
  const client = new QueryClient()
  const spy = vi.spyOn(client, 'invalidateQueries')
  renderHook(() => useLive(), { wrapper: withClient(client) })
  FakeSource.made[0]?.send({ kind: 'reload' })
  expect(spy).toHaveBeenCalledWith()
})

test('a stream the server refused is not opened again at once, and the session is checked once', () => {
  const client = new QueryClient()
  const check = vi.spyOn(session, 'check').mockResolvedValue()
  renderHook(() => useLive(), { wrapper: withClient(client) })
  const s = FakeSource.made[0]
  s.readyState = FakeSource.CLOSED
  s.onerror?.()
  s.onerror?.()
  expect(check).toHaveBeenCalledOnce()
  expect(FakeSource.made).toHaveLength(1)
})

test('a stream that broke while the session still counts opens again after a pause, and everything is loaded again', async () => {
  vi.useFakeTimers()
  try {
    const client = new QueryClient()
    const spy = vi.spyOn(client, 'invalidateQueries')
    vi.spyOn(session, 'check').mockResolvedValue()
    renderHook(() => useLive(), { wrapper: withClient(client) })
    const s = FakeSource.made[0]
    s.readyState = FakeSource.CLOSED
    s.onerror?.()
    await vi.advanceTimersByTimeAsync(4_000)
    expect(FakeSource.made).toHaveLength(1)
    await vi.advanceTimersByTimeAsync(2_000)
    expect(FakeSource.made).toHaveLength(2)
    expect(spy).toHaveBeenCalledWith() // what happened during the break was missed
  } finally {
    vi.useRealTimers()
  }
})

test('signed out: no stream at all', () => {
  session.reset()
  renderHook(() => useLive(), { wrapper: withClient(new QueryClient()) })
  expect(FakeSource.made).toHaveLength(0)
})

test('text that is not an event is ignored', () => {
  const client = new QueryClient()
  const spy = vi.spyOn(client, 'invalidateQueries')
  renderHook(() => useLive(), { wrapper: withClient(client) })
  FakeSource.made[0]?.onmessage?.(new MessageEvent('message', { data: 'not json' }))
  expect(spy).not.toHaveBeenCalled()
})
