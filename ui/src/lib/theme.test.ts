import { beforeEach, expect, test, vi } from 'vitest'
import { applyTheme, toggleTheme } from './theme'

const prefersDark = (dark: boolean) => vi.stubGlobal('matchMedia', (q: string) => ({ matches: dark && q.includes('dark'), media: q, addEventListener() {}, removeEventListener() {} }))

beforeEach(() => document.documentElement.classList.remove('dark'))

test('without a choice the page follows the device', () => {
  prefersDark(true)
  applyTheme()
  expect(document.documentElement.classList.contains('dark')).toBe(true)
  prefersDark(false)
  applyTheme()
  expect(document.documentElement.classList.contains('dark')).toBe(false)
})

test('switching light and dark is remembered in this browser', () => {
  prefersDark(false)
  applyTheme()
  toggleTheme()
  expect(document.documentElement.classList.contains('dark')).toBe(true)
  expect(localStorage.getItem('csm-theme')).toBe('dark')
  document.documentElement.classList.remove('dark')
  applyTheme()
  expect(document.documentElement.classList.contains('dark')).toBe(true)
  toggleTheme()
  expect(localStorage.getItem('csm-theme')).toBe('light')
})
