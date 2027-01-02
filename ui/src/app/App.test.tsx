import { act, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'
import { session } from '@/lib/session'
import { renderAt, serve, sites, version } from '@/test/app'
import { App } from './App'

const signedIn = { 'GET /setup': { status: 200, body: { needed: false, reset: false } }, 'GET /me': { status: 200, body: { name: 'Maya', role: 'admin' } }, 'GET /system/capabilities': { status: 200, body: { sites } }, 'GET /system/version': { status: 200, body: version } }

test('setup is shown while a setup code is live', async () => {
  serve({ 'GET /setup': { status: 200, body: { needed: true, reset: false } } })
  const { location } = renderAt(<App />, { path: '/', person: null })
  expect(await screen.findByRole('heading', { level: 1, name: 'Welcome' })).toBeTruthy()
  expect(location.history?.at(-1)).toBe('/setup')
})

test('after reset-admin, setup gives the admin a new password', async () => {
  serve({ 'GET /setup': { status: 200, body: { needed: true, reset: true } } })
  renderAt(<App />, { path: '/', person: null })
  expect(await screen.findByRole('heading', { level: 1, name: 'Set a new admin password' })).toBeTruthy()
})

test('sign-in is shown when nobody is signed in', async () => {
  serve({ 'GET /setup': { status: 200, body: { needed: false, reset: false } }, 'GET /me': { status: 401, body: { code: 'signed_out', message: 'Sign in' } } })
  renderAt(<App />, { path: '/s/harbor/home', person: null })
  expect(await screen.findByRole('heading', { level: 1, name: 'Sign in' })).toBeTruthy()
})

test('a signed-in person sees the frame, and the bare address opens the overview of all sites', async () => {
  serve(signedIn)
  const { location } = renderAt(<App />, { path: '/', person: null })
  expect(await screen.findByRole('navigation', { name: 'Main' })).toBeTruthy()
  expect(location.history?.at(-1)).toBe('/all/home')
})

test('when the session ends later, sign-in is shown once', async () => {
  serve(signedIn)
  const { client } = renderAt(<App />, { path: '/all/home', person: null })
  await screen.findByRole('navigation', { name: 'Main' })
  await waitFor(() => expect(client.getQueryData(['system', 'all', 'version'])).toBeTruthy())
  act(() => session.signedOut())
  expect(await screen.findByRole('heading', { level: 1, name: 'Sign in' })).toBeTruthy()
  expect(screen.queryByRole('navigation', { name: 'Main' })).toBeNull()
  // What the last person saw is not kept for the next one.
  expect(client.getQueryCache().getAll().filter((q) => q.queryKey[0] === 'system')).toEqual([])
})

test('when the manager does not answer, it says so and can try again', async () => {
  const user = userEvent.setup()
  let answers = 0
  serve({ ...signedIn, 'GET /setup': () => (answers++ === 0 ? { status: 502, body: { code: 'unreachable', message: 'x' } } : { status: 200, body: { needed: false, reset: false } }) })
  renderAt(<App />, { path: '/', person: null })
  expect(await screen.findByText('The manager did not answer')).toBeTruthy()
  await user.click(screen.getByRole('button', { name: 'Try again' }))
  await waitFor(() => expect(screen.getByRole('navigation', { name: 'Main' })).toBeTruthy())
})
