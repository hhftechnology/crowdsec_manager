import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { expect, test, vi } from 'vitest'
import { Router } from 'wouter'
import { memoryLocation } from 'wouter/memory-location'
import { session } from '@/lib/session'
import { pathFor, useSite } from './SiteSwitcher'

const sites = { sites: [
  { id: 'harbor', name: 'Harbor', online: true, setup: 'independent', reached_by: 'docker', proxies: [] },
  { id: 'office', name: 'Office', online: false, setup: 'independent', reached_by: 'helper', proxies: [] },
] }
const at = (path: string) => {
  session.signedIn({ name: 'Maya', role: 'admin' })
  vi.stubGlobal('fetch', vi.fn<(r: Request) => Promise<Response>>(async () => new Response(JSON.stringify(sites), { status: 200, headers: { 'Content-Type': 'application/json' } })))
  const { hook } = memoryLocation({ path })
  const client = new QueryClient()
  return ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}><Router hook={hook}>{children}</Router></QueryClientProvider>
}

test('the site is in the address', async () => {
  const { result } = renderHook(() => useSite(), { wrapper: at('/s/office/allowlists') })
  expect(result.current.slug).toBe('office')
  await waitFor(() => expect(result.current.name).toBe('Office'))
  expect(result.current.online).toBe(false)
})

test('all sites together', async () => {
  const { result } = renderHook(() => useSite(), { wrapper: at('/all/home') })
  expect(result.current).toEqual({ slug: 'all', name: 'All sites', online: true })
})

test('an address without a site means all sites', () => {
  const { result } = renderHook(() => useSite(), { wrapper: at('/') })
  expect(result.current.slug).toBe('all')
})

test('a site that is not known keeps its slug and says it is not online', async () => {
  const { result } = renderHook(() => useSite(), { wrapper: at('/s/gone/home') })
  await waitFor(() => expect(result.current.name).toBe('gone'))
  expect(result.current.online).toBe(false)
})

test('choosing another site keeps the page', () => {
  expect(pathFor('harbor', '/s/office/allowlists')).toBe('/s/harbor/allowlists')
  expect(pathFor('all', '/s/office/allowlists')).toBe('/all/allowlists')
  expect(pathFor('cabin', '/all/home')).toBe('/s/cabin/home')
  expect(pathFor('cabin', '/')).toBe('/s/cabin/home')
})
