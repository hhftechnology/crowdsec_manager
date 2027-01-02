import AxeBuilder from '@axe-core/playwright'
import { type Page, expect, test } from '@playwright/test'
import { serve } from './server'

const sizes = [{ name: '1440', width: 1440, height: 900 }, { name: '360', width: 360, height: 780 }] as const
const themes = ['light', 'dark'] as const

/** No finding from axe, and a picture of the screen for the person who reviews it. */
const look = async (page: Page, screen: string, size: { name: string; width: number }, theme: (typeof themes)[number]) => {
  const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze()
  expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)).toEqual([])
  // Fitts: everything that takes a press is at least 32 px tall, 44 px on a phone.
  const least = size.width < 1024 ? 44 : 32
  const small = await page.locator('button:visible, a[href]:visible, [role="button"]:visible').evaluateAll((els, min) => els.flatMap((el) => {
    const own = el.getBoundingClientRect().height
    const press = Number.parseFloat(getComputedStyle(el, '::before').height) || 0
    return Math.max(own, press) + 0.5 < min ? [`${el.getAttribute('aria-label') ?? el.textContent?.trim()}: ${Math.round(Math.max(own, press))} px`] : []
  }), least)
  expect(small).toEqual([])
  await page.screenshot({ path: `test-results/pictures/${screen}-${size.name}-${theme}.png`, fullPage: true })
}

for (const size of sizes) test.describe(`${size.name} px`, () => {
  // A phone is touched, and Chromium then answers (pointer: coarse) as a phone does.
  test.use({ viewport: { width: size.width, height: size.height }, hasTouch: size.width < 1024, isMobile: size.width < 1024 })
  for (const theme of themes) {
    test(`set up, sign out and sign in again at ${size.name} px, ${theme}`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: theme })
      const state = await serve(page)

      await page.goto('/')
      await expect(page.getByRole('heading', { level: 1, name: 'Welcome' })).toBeVisible()
      await expect(page).toHaveURL(/\/setup$/)
      await look(page, 'setup', size, theme)

      await page.getByRole('textbox', { name: 'Setup code' }).fill(state.code)
      await page.getByRole('textbox', { name: 'Your name' }).fill('Maya')
      await page.getByLabel('Password').fill('correct horse battery')
      await page.getByRole('button', { name: 'Create account' }).click()
      await expect(page).toHaveURL(/\/all\/home$/)
      await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
      await look(page, 'home', size, theme)

      if (size.width < 1024) {
        await page.getByRole('button', { name: 'Menu' }).click()
        await expect(page.getByRole('dialog', { name: 'Menu' })).toBeVisible()
        await look(page, 'phone-menu', size, theme)
      }
      await page.getByRole('button', { name: 'Sign out' }).click()
      await expect(page.getByRole('dialog', { name: 'Menu' })).toBeHidden()
      await expect(page.getByRole('heading', { level: 1, name: 'Sign in' })).toBeVisible()
      await look(page, 'sign-in', size, theme)

      await page.getByRole('textbox', { name: 'Name' }).fill('Maya')
      await page.getByLabel('Password').fill('wrong password')
      await page.getByRole('button', { name: 'Sign in' }).click()
      await expect(page.getByText('The name or the password is wrong.')).toBeVisible()

      await page.getByLabel('Password').fill('correct horse battery')
      await page.getByRole('button', { name: 'Sign in' }).click()
      await expect(page).toHaveURL(/\/all\/home$/)
      await expect(page.getByRole('navigation', { name: size.width < 1024 ? 'Quick' : 'Main' })).toBeVisible()
    })
  }
})

test('the menu closes to icons with Ctrl B, stays closed after a reload, and the site chooser opens another site', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  const state = await serve(page)
  Object.assign(state, { needed: false, signedIn: true, name: 'Maya', password: 'correct horse battery' })
  await page.goto('/all/home')
  const main = page.getByRole('navigation', { name: 'Main' })
  await expect(main.getByRole('button', { name: 'Collapse' })).toBeVisible()
  await page.keyboard.press('Control+b')
  await expect(main.getByRole('button', { name: 'Expand' })).toBeVisible()
  await page.reload()
  await expect(main.getByRole('button', { name: 'Expand' })).toBeVisible()
  await page.keyboard.press('Control+b')
  await main.getByRole('button', { name: 'All sites. Change site' }).click()
  const dialog = page.getByRole('dialog', { name: 'Choose a site' })
  await expect(dialog.getByText('Offline')).toBeVisible()
  await look(page, 'site-chooser', sizes[0], 'light')
  await dialog.getByRole('link', { name: 'Open Harbor' }).click()
  await expect(page).toHaveURL(/\/s\/harbor\/home$/)
})
