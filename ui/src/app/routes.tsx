import type { ComponentType } from 'react'

type Page = { default: ComponentType }

const mark = 'csm-reloaded'

/**
 * Loads a page's file when it is opened. After an update the old file names are gone: the first miss
 * reloads the app once, to get the new ones. A second miss in a row is a real error, shown as such.
 */
export const loadOnce = (load: () => Promise<Page>, reload = () => location.reload()) => async (): Promise<Page> => {
  try {
    const page = await load()
    sessionStorage.removeItem(mark)
    return page
  } catch (e) {
    if (sessionStorage.getItem(mark)) {
      sessionStorage.removeItem(mark)
      throw e
    }
    sessionStorage.setItem(mark, '1')
    reload()
    return new Promise<Page>(() => {}) // the page is going away
  }
}

export type Group = 'Overview' | 'Threats' | 'Protection' | 'Proxy' | 'Logs' | 'System'

/** The menu, in its order. A page joins it when it is built. Every page is loaded when opened. */
export const pages: { path: string; group: Group; name: string; load: () => Promise<Page> }[] = [
  { path: 'home', group: 'Overview', name: 'Overview', load: loadOnce(() => import('@/pages/overview/HomePage')) },
]
