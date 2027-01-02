import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'
import { session } from '@/lib/session'
import { renderAt, serve } from '@/test/app'
import { Setup } from './Setup'

const fill = async (code: string, name: string, password: string) => {
  const user = userEvent.setup()
  if (code) await user.type(screen.getByRole('textbox', { name: 'Setup code' }), code)
  if (name) await user.type(screen.getByRole('textbox', { name: 'Your name' }), name)
  if (password) await user.type(screen.getByLabelText('Password'), password)
  await user.click(screen.getByRole('button', { name: 'Create account' }))
}

test('the code from the log makes the first admin, who is then signed in', async () => {
  const calls = serve({ 'POST /setup': { status: 201, body: { name: 'Maya', role: 'admin' } } })
  const { location } = renderAt(<Setup />, { path: '/', person: null })
  await fill('ABCDE-FGHIJ-KLMNO-PQRST', 'Maya', 'correct horse battery')
  await waitFor(() => expect(session.get()).toEqual({ state: 'signed-in', person: { name: 'Maya', role: 'admin' } }))
  expect(calls).toEqual([{ method: 'POST', path: '/setup', body: { code: 'ABCDE-FGHIJ-KLMNO-PQRST', name: 'Maya', password: 'correct horse battery' } }])
  expect(location.history?.at(-1)).toBe('/all/home')
})

test('the steps show how far it is, with this one first', () => {
  serve({})
  renderAt(<Setup />, { path: '/', person: null })
  const steps = screen.getAllByRole('listitem').map((li) => li.textContent)
  expect(steps).toEqual(['1Sign in', '2Find', '3Confirm', '4Test', '5Logs', '6Protect', '7Done'])
  expect(screen.getByText('Sign in').closest('li')?.getAttribute('aria-current')).toBe('step')
  expect(screen.getByRole('heading', { level: 1, name: 'Welcome' })).toBeTruthy()
})

test('a password under 12 characters is named before anything is sent', async () => {
  const calls = serve({})
  renderAt(<Setup />, { path: '/', person: null })
  await fill('ABCDE-FGHIJ-KLMNO-PQRST', 'Maya', 'short')
  expect(await screen.findByText('Use at least 12 characters.')).toBeTruthy()
  expect(calls).toEqual([])
})

test('every empty field is named, and nothing is sent', async () => {
  const calls = serve({})
  renderAt(<Setup />, { path: '/', person: null })
  await fill('', '', '')
  expect(await screen.findByText('Enter the code from the log.')).toBeTruthy()
  expect(screen.getByText('Enter your name.')).toBeTruthy()
  expect(screen.getByText('Use at least 12 characters.')).toBeTruthy()
  expect(calls).toEqual([])
})

test('a wrong or old code says where the right one is', async () => {
  serve({ 'POST /setup': { status: 403, body: { code: 'setup_code', message: 'no' } } })
  renderAt(<Setup />, { path: '/', person: null })
  await fill('ABCDE-FGHIJ-KLMNO-PQRST', 'Maya', 'correct horse battery')
  expect(await screen.findByText('This is not the code in the log. A restart makes a new one, so look at the newest lines.')).toBeTruthy()
})

test('when an admin exists already, it offers sign-in', async () => {
  serve({ 'POST /setup': { status: 409, body: { code: 'setup_done', message: 'done' } } })
  renderAt(<Setup />, { path: '/', person: null })
  await fill('ABCDE-FGHIJ-KLMNO-PQRST', 'Maya', 'correct horse battery')
  expect(await screen.findByText('An admin exists already.')).toBeTruthy()
  expect(screen.getByRole('link', { name: 'Sign in' }).getAttribute('href')).toBe('/sign-in')
})

test('when the manager does not answer, what was typed stays', async () => {
  serve({ 'POST /setup': () => { throw new TypeError('Failed to fetch') } })
  renderAt(<Setup />, { path: '/', person: null })
  await fill('ABCDE-FGHIJ-KLMNO-PQRST', 'Maya', 'correct horse battery')
  expect(await screen.findByText('The manager did not answer. Check that it is running, then try again.')).toBeTruthy()
  expect(screen.getByRole<HTMLInputElement>('textbox', { name: 'Setup code' }).value).toBe('ABCDE-FGHIJ-KLMNO-PQRST')
})

test('after reset-admin it asks only for the printed code and a new password: the admin keeps their name', async () => {
  const calls = serve({ 'POST /setup': { status: 201, body: { name: 'Maya', role: 'admin' } } })
  renderAt(<Setup reset />, { path: '/', person: null })
  expect(screen.getByRole('heading', { level: 1, name: 'Set a new admin password' })).toBeTruthy()
  expect(screen.getByText('Use the code that reset-admin printed on the server. It works for an hour.')).toBeTruthy()
  expect(screen.queryByText('Create the first admin account. The setup code is in this container\'s log.')).toBeNull()
  expect(screen.queryByRole('textbox', { name: /name/i })).toBeNull()
  const user = userEvent.setup()
  await user.type(screen.getByRole('textbox', { name: 'Setup code' }), 'ABCDE-FGHIJ-KLMNO-PQRST')
  await user.type(screen.getByLabelText('New password'), 'correct horse battery')
  await user.click(screen.getByRole('button', { name: 'Set password' }))
  await waitFor(() => expect(calls).toHaveLength(1))
  expect(calls[0]?.body).toEqual({ code: 'ABCDE-FGHIJ-KLMNO-PQRST', password: 'correct horse battery' })
})

test('after reset-admin a wrong code says where the printed one is', async () => {
  serve({ 'POST /setup': { status: 403, body: { code: 'setup_code', message: 'no' } } })
  renderAt(<Setup reset />, { path: '/', person: null })
  const user = userEvent.setup()
  await user.type(screen.getByRole('textbox', { name: 'Setup code' }), 'ABCDE-FGHIJ-KLMNO-PQRST')
  await user.type(screen.getByLabelText('New password'), 'correct horse battery')
  await user.click(screen.getByRole('button', { name: 'Set password' }))
  expect(await screen.findByText('This is not the code that reset-admin printed, or its hour is over. Run it again for a new one.')).toBeTruthy()
})

test('after too many wrong codes it says when to try again', async () => {
  serve({ 'POST /setup': { status: 429, headers: { 'Retry-After': '30' }, body: { code: 'too_many', message: 'wait' } } })
  renderAt(<Setup />, { path: '/', person: null })
  await fill('ABCDE-FGHIJ-KLMNO-PQRST', 'Maya', 'correct horse battery')
  expect(await screen.findByText('Too many tries. Try again in 1 minute.')).toBeTruthy()
})
