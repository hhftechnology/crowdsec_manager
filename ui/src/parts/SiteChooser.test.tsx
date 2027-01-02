import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, test } from 'vitest'
import { renderAt, serve, sites } from '@/test/app'
import { SiteChooser } from './SiteChooser'

beforeEach(() => {
  serve({ 'GET /system/capabilities': { status: 200, body: { sites } } })
})

test('the chooser names the site of the address', async () => {
  renderAt(<SiteChooser />, { path: '/s/harbor/home' })
  expect(await screen.findByRole('button', { name: 'Harbor. Change site' })).toBeTruthy()
})

test('every site is listed with all sites first, the offline one says so, and the current one is marked', async () => {
  const user = userEvent.setup()
  renderAt(<SiteChooser />, { path: '/all/home' })
  await user.click(screen.getByRole('button', { name: 'All sites. Change site' }))
  const dialog = await screen.findByRole('dialog', { name: 'Choose a site' })
  const rows = within(dialog).getAllByRole('listitem')
  expect(rows.map((r) => r.textContent?.match(/^(All sites|Harbor|Office)/)?.[0])).toEqual(['All sites', 'Harbor', 'Office'])
  expect(within(rows[0]).getByText('Current')).toBeTruthy()
  expect(within(rows[2]).getByText('Offline')).toBeTruthy()
})

test('opening another site keeps the page, and closes the chooser', async () => {
  const user = userEvent.setup()
  const { location } = renderAt(<SiteChooser />, { path: '/all/allowlists' })
  await user.click(screen.getByRole('button', { name: 'All sites. Change site' }))
  const dialog = await screen.findByRole('dialog', { name: 'Choose a site' })
  await user.click(within(dialog).getByRole('link', { name: 'Open Office' }))
  expect(location.history?.at(-1)).toBe('/s/office/allowlists')
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Choose a site' })).toBeNull())
})

test('when the sites cannot be loaded the chooser says so and can try again', async () => {
  const user = userEvent.setup()
  serve({ 'GET /system/capabilities': { status: 502, body: { code: 'unreachable', message: 'No answer' } } })
  renderAt(<SiteChooser />, { path: '/all/home' })
  await user.click(screen.getByRole('button', { name: 'All sites. Change site' }))
  const dialog = await screen.findByRole('dialog', { name: 'Choose a site' })
  expect(await within(dialog).findByText('The list of sites did not load')).toBeTruthy()
  expect(within(dialog).getByRole('button', { name: 'Try again' })).toBeTruthy()
})
