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

test('signed out, the calls that sign in or set up still go out, and their 401 ends no session', async () => {
  session.signedIn({ name: 'Maya', role: 'admin' })
  answer(401)
  await api.GET('/system/version')
  const fetch = answer(401)
  await api.POST('/session', { body: { name: 'Maya', password: 'wrong password' } })
  await api.GET('/setup')
  await api.POST('/setup', { body: { code: 'A', name: 'Maya', password: 'correct horse battery' } })
  expect(fetch).toHaveBeenCalledTimes(3)
  session.reset()
  await api.POST('/session', { body: { name: 'Maya', password: 'wrong password' } })
  expect(session.get().state).toBe('unknown')
})
