import { expect, test, vi } from 'vitest'
import { loadOnce, pages } from './routes'

const page = { default: () => null }

test('a missing page file reloads once', async () => {
  const reload = vi.fn<() => void>()
  const load = loadOnce(async () => { throw new TypeError('Failed to fetch dynamically imported module') }, reload)
  void load()
  await vi.waitFor(() => expect(reload).toHaveBeenCalledOnce())
  // After that reload the file is still missing: the page shows its error state, with no second reload.
  await expect(loadOnce(async () => { throw new TypeError('gone') }, reload)()).rejects.toThrow('gone')
  expect(reload).toHaveBeenCalledOnce()
})

test('a page that loads clears the mark, so a later update may reload again', async () => {
  const reload = vi.fn<() => void>()
  sessionStorage.setItem('csm-reloaded', '1')
  await expect(loadOnce(async () => page, reload)()).resolves.toBe(page)
  void loadOnce(async () => { throw new TypeError('gone') }, reload)()
  await vi.waitFor(() => expect(reload).toHaveBeenCalledOnce())
})

test('every page has a group of the menu, a name and its own path', () => {
  const groups = ['Overview', 'Threats', 'Protection', 'Proxy', 'Logs', 'System']
  expect(pages.length).toBeGreaterThan(0)
  for (const p of pages) {
    expect(groups).toContain(p.group)
    expect(p.name).toMatch(/^[A-Z][a-z ]*$|^[A-Z]+$/)
    expect(p.path).toMatch(/^[a-z-]*$/)
  }
  expect(new Set(pages.map((p) => p.path)).size).toBe(pages.length)
})
