import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render } from '@testing-library/react'
import type { ReactNode } from 'react'
import { vi } from 'vitest'
import { Router } from 'wouter'
import { memoryLocation } from 'wouter/memory-location'
import { type Person, session } from '@/lib/session'

type Answer = { status: number; body?: unknown; headers?: Record<string, string> }
/** Answers by "METHOD /path" under /api/v1. Anything else answers 404, so a test sees calls it did not expect. */
export type Server = Record<string, Answer | ((request: Request) => Answer | Promise<Answer>)>

export const sites = [
  { id: 'harbor', name: 'Harbor', online: true, setup: 'independent', reached_by: 'docker', proxies: [] },
  { id: 'office', name: 'Office', online: false, setup: 'independent', reached_by: 'helper', proxies: [] },
]
export const version = { version: '3.0.0', commit: 'a1b2c3d', built_at: '2026-12-30T00:00:00Z' }

/** The calls the page made, in order, as "METHOD /path". */
export const serve = (server: Server) => {
  const calls: { method: string; path: string; body: unknown }[] = []
  const answer = async (input: Request) => {
    const url = new URL(input.url)
    const path = url.pathname.replace(/^\/api\/v1/, '')
    const text = input.method === 'GET' ? '' : await input.text()
    calls.push({ method: input.method, path, body: text ? JSON.parse(text) : undefined })
    const a = server[`${input.method} ${path}`] ?? { status: 404, body: { code: 'not_found', message: 'Not found' } }
    const { status, body, headers } = typeof a === 'function' ? await a(input) : a
    return new Response(status === 204 || body === undefined ? null : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } })
  }
  vi.stubGlobal('fetch', vi.fn(answer))
  return calls
}

/** A stream that never sends anything: jsdom has none, and these tests are not about live updates. */
class QuietSource {
  static readonly CLOSED = 2
  readyState = 1
  onmessage = null
  onerror = null
  close() { this.readyState = 2 }
}

/** Draws ui at an address, with a fresh cache, signed in as person unless it is null. */
const maya: Person = { name: 'Maya', role: 'admin' }
export const renderAt = (ui: ReactNode, { path = '/all/home', person = maya }: { path?: string; person?: Person | null } = {}) => {
  vi.stubGlobal('EventSource', QuietSource)
  if (person) session.signedIn(person)
  else session.reset()
  const location = memoryLocation({ path, record: true })
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const view = render(<QueryClientProvider client={client}><Router hook={location.hook}>{ui}</Router></QueryClientProvider>)
  return { ...view, location, client }
}
