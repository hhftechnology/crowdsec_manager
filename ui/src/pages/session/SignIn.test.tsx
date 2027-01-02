import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'
import { session } from '@/lib/session'
import { renderAt, serve } from '@/test/app'
import { SignIn } from './SignIn'

const me = { status: 200, body: { name: 'Maya', role: 'admin' } }
const fill = async (name: string, password: string) => {
  const user = userEvent.setup()
  if (name) await user.type(screen.getByRole('textbox', { name: 'Name' }), name)
  if (password) await user.type(screen.getByLabelText('Password'), password)
  await user.click(screen.getByRole('button', { name: 'Sign in' }))
}

test('signs in with name and password, and opens the overview', async () => {
  const calls = serve({ 'POST /session': { status: 204 }, 'GET /me': me })
  const { location } = renderAt(<SignIn />, { path: '/', person: null })
  await fill('Maya', 'correct horse battery')
  await waitFor(() => expect(session.get()).toEqual({ state: 'signed-in', person: { name: 'Maya', role: 'admin' } }))
  expect(calls[0]).toEqual({ method: 'POST', path: '/session', body: { name: 'Maya', password: 'correct horse battery' } })
  expect(location.history?.at(-1)).toBe('/all/home')
})

test('after a session ended, signing in again works without a reload', async () => {
  const calls = serve({ 'POST /session': { status: 204 }, 'GET /me': me })
  const { location } = renderAt(<SignIn />, { path: '/', person: null })
  session.signedOut()
  await fill('Maya', 'correct horse battery')
  await waitFor(() => expect(session.get().state).toBe('signed-in'))
  expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual(['POST /session', 'GET /me'])
  expect(location.history?.at(-1)).toBe('/all/home')
})

test('a wrong name or password says so, without saying which', async () => {
  serve({ 'POST /session': { status: 401, body: { code: 'sign_in_failed', message: 'no' } } })
  renderAt(<SignIn />, { path: '/', person: null })
  await fill('Maya', 'wrong password')
  expect(await screen.findByText('The name or the password is wrong.')).toBeTruthy()
  expect(session.get().state).not.toBe('signed-in')
})

test('after too many tries it says when to try again', async () => {
  serve({ 'POST /session': { status: 429, headers: { 'Retry-After': '90' }, body: { code: 'too_many', message: 'wait' } } })
  renderAt(<SignIn />, { path: '/', person: null })
  await fill('Maya', 'wrong password')
  expect(await screen.findByText('Too many tries. Try again in 2 minutes.')).toBeTruthy()
})

test('when the manager does not answer, nothing is lost and it can be tried again', async () => {
  serve({ 'POST /session': () => { throw new TypeError('Failed to fetch') } })
  renderAt(<SignIn />, { path: '/', person: null })
  await fill('Maya', 'correct horse battery')
  expect(await screen.findByText('The manager did not answer. Check that it is running, then try again.')).toBeTruthy()
  expect(screen.getByRole<HTMLInputElement>('textbox', { name: 'Name' }).value).toBe('Maya')
})

test('an empty field is named, and nothing is sent', async () => {
  const calls = serve({})
  renderAt(<SignIn />, { path: '/', person: null })
  await fill('', '')
  expect(await screen.findByText('Enter your name.')).toBeTruthy()
  expect(screen.getByText('Enter your password.')).toBeTruthy()
  expect(calls).toEqual([])
})

test('the page says how to get back in when locked out, and has one main button', () => {
  serve({})
  renderAt(<SignIn />, { path: '/', person: null })
  expect(screen.getByRole('heading', { level: 1, name: 'Sign in' })).toBeTruthy()
  expect(screen.getByText('crowdsec-manager reset-admin')).toBeTruthy()
  expect(screen.getAllByRole('button')).toHaveLength(1)
})
