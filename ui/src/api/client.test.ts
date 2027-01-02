import { expect, test, vi } from 'vitest'
import { api } from './client'
import { session } from '@/lib/session'

const answer = (status: number) => {
  const fetch = vi.fn<(request: Request) => Promise<Response>>(async () => new Response(JSON.stringify({ code: status === 401 ? 'signed_out' : 'ok', message: 'x' }), { status, headers: { 'Content-Type': 'application/json' } }))
  vi.stubGlobal('fetch', fetch)
  return fetch
}

test('401 from any call shows sign-in once, and no further call is made', async () => {
  session.reset()
  const seen = vi.fn<() => void>()
  const stop = session.subscribe(seen)
  const fetch = answer(401)
  await api.GET('/system/version')
  expect(session.get().state).toBe('signed-out')
  expect(seen).toHaveBeenCalledOnce()
  await expect(api.GET('/system/capabilities')).rejects.toThrow(/signed out/)
  await expect(api.GET('/system/version')).rejects.toThrow(/signed out/)
  expect(fetch).toHaveBeenCalledOnce()
  expect(seen).toHaveBeenCalledOnce()
  stop()
})

test('calls go out again after signing in', async () => {
  session.reset()
  answer(401)
  await api.GET('/system/version')
  session.signedIn({ name: 'Maya', role: 'admin' })
  const fetch = answer(200)
  await api.GET('/system/version')
  expect(fetch).toHaveBeenCalledOnce()
})
