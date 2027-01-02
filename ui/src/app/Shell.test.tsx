import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, test } from 'vitest'
import { session } from '@/lib/session'
import { renderAt, serve, sites, version } from '@/test/app'
import { Shell } from './Shell'

beforeEach(() => {
  serve({ 'GET /system/capabilities': { status: 200, body: { sites } }, 'GET /system/version': { status: 200, body: version }, 'DELETE /session': { status: 204 } })
})

const main = () => screen.getByRole('navigation', { name: 'Main' })

test('menu closes to icons and is remembered', async () => {
  const user = userEvent.setup()
  const first = renderAt(<Shell />)
  await user.click(within(main()).getByRole('button', { name: 'Collapse' }))
  expect(within(main()).getByRole('button', { name: 'Expand' }).getAttribute('aria-expanded')).toBe('false')
  expect(within(main()).queryByText('Overview')).toBeNull() // only the icon, its name is the tooltip
  first.unmount()
  renderAt(<Shell />)
  expect(within(main()).getByRole('button', { name: 'Expand' })).toBeTruthy()
})

test('Ctrl B closes the menu to icons and opens it again', async () => {
  const user = userEvent.setup()
  renderAt(<Shell />)
  await user.keyboard('{Control>}b{/Control}')
  expect(within(main()).getByRole('button', { name: 'Expand' })).toBeTruthy()
  await user.keyboard('{Control>}b{/Control}')
  expect(within(main()).getByRole('button', { name: 'Collapse' })).toBeTruthy()
})

test('phone menu: Close, Escape and choosing a page close it, and focus returns to the menu button', async () => {
  const user = userEvent.setup()
  renderAt(<Shell />)
  const button = screen.getByRole('button', { name: 'Menu' })

  await user.click(button)
  await user.click(within(await screen.findByRole('dialog', { name: 'Menu' })).getByRole('button', { name: 'Close menu' }))
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Menu' })).toBeNull())
  await waitFor(() => expect(document.activeElement).toBe(button))

  await user.click(button)
  await screen.findByRole('dialog', { name: 'Menu' })
  await user.keyboard('{Escape}')
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Menu' })).toBeNull())
  await waitFor(() => expect(document.activeElement).toBe(button))

  await user.click(button)
  await user.click(within(await screen.findByRole('dialog', { name: 'Menu' })).getByRole('link', { name: 'Overview' }))
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Menu' })).toBeNull())
  await waitFor(() => expect(document.activeElement).toBe(button))
})

test('links of the project say they open in a new tab', () => {
  renderAt(<Shell />)
  for (const name of ['Documentation', 'Source on GitHub', 'Community forum']) {
    const link = within(main()).getByRole('link', { name: `${name} (opens in new tab)` })
    expect(link.getAttribute('target')).toBe('_blank')
    expect(link.getAttribute('rel')).toBe('noopener noreferrer')
  }
})

test('the menu shows the version, and says in words when an update is ready', async () => {
  serve({ 'GET /system/capabilities': { status: 200, body: { sites } }, 'GET /system/version': { status: 200, body: { ...version, newer: '3.0.1' } } })
  renderAt(<Shell />)
  expect(await within(main()).findByText('Version 3.0.0')).toBeTruthy()
  expect(within(main()).getByText('Update ready')).toBeTruthy()
})

test('the page is named in the bar above it, and the site of the address is chosen', async () => {
  renderAt(<Shell />, { path: '/s/harbor/home' })
  expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeTruthy()
  expect(await within(main()).findByRole('button', { name: /Harbor/ })).toBeTruthy()
})

test('an unknown page says so and offers the overview', async () => {
  renderAt(<Shell />, { path: '/all/no-such-page' })
  expect(await screen.findByRole('heading', { level: 1, name: 'Page not found' })).toBeTruthy()
  expect(screen.getByRole('link', { name: 'Open the overview' }).getAttribute('href')).toBe('/all/home')
})

test('the person is named at the foot of the menu, and Sign out ends the session', async () => {
  const user = userEvent.setup()
  const calls = serve({ 'GET /system/capabilities': { status: 200, body: { sites } }, 'GET /system/version': { status: 200, body: version }, 'DELETE /session': { status: 204 } })
  renderAt(<Shell />)
  expect(within(main()).getByText('Maya')).toBeTruthy()
  await user.click(within(main()).getByRole('button', { name: 'Sign out' }))
  await waitFor(() => expect(session.get().state).toBe('signed-out'))
  expect(calls.filter((c) => c.method === 'DELETE').map((c) => c.path)).toEqual(['/session'])
})

test('a sign-out that does not reach the manager keeps the person signed in, and says so', async () => {
  const user = userEvent.setup()
  let tries = 0
  serve({ 'GET /system/capabilities': { status: 200, body: { sites } }, 'GET /system/version': { status: 200, body: version }, 'DELETE /session': () => (tries++ === 0 ? { status: 502, body: { code: 'unreachable', message: 'x' } } : { status: 204 }) })
  renderAt(<Shell />)
  await user.click(within(main()).getByRole('button', { name: 'Sign out' }))
  expect(await screen.findByText('Sign out did not reach the manager. You are still signed in.')).toBeTruthy()
  expect(session.get().state).toBe('signed-in')
  await user.click(screen.getByRole('button', { name: 'Try again' }))
  await waitFor(() => expect(session.get().state).toBe('signed-out'))
})

test('on phones a bar at the bottom holds the pages that exist, and More opens the menu', async () => {
  const user = userEvent.setup()
  renderAt(<Shell />)
  const quick = screen.getByRole('navigation', { name: 'Quick' })
  expect(within(quick).getAllByRole('link').map((a) => a.textContent)).toEqual(['Home'])
  expect(within(quick).getByRole('link', { name: 'Home' }).getAttribute('aria-current')).toBe('page')
  const more = within(quick).getByRole('button', { name: 'More' })
  await user.click(more)
  await user.keyboard('{Escape}')
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Menu' })).toBeNull())
  await waitFor(() => expect(document.activeElement).toBe(more))
})

test('closed to icons, the menu still has the version, light and dark, the person and Sign out', async () => {
  const user = userEvent.setup()
  localStorage.setItem('csm-menu', 'closed')
  const calls = serve({ 'GET /system/capabilities': { status: 200, body: { sites } }, 'GET /system/version': { status: 200, body: { ...version, newer: '3.0.1' } }, 'DELETE /session': { status: 204 } })
  renderAt(<Shell />)
  expect(await within(main()).findByLabelText('Version 3.0.0, update ready')).toBeTruthy()
  expect(within(main()).getByRole('button', { name: 'Switch light and dark' })).toBeTruthy()
  expect(within(main()).getByLabelText('Maya')).toBeTruthy()
  await user.click(within(main()).getByRole('button', { name: 'Sign out' }))
  await waitFor(() => expect(calls.some((c) => c.method === 'DELETE')).toBe(true))
})

test('an address with a site and no page opens its overview, and an address outside the app says there is no page', async () => {
  const first = renderAt(<Shell />, { path: '/s/harbor' })
  expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeTruthy()
  first.unmount()
  renderAt(<Shell />, { path: '/elsewhere' })
  expect(screen.getByRole('heading', { level: 1, name: 'Page not found' })).toBeTruthy()
})
