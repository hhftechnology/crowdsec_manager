import createClient, { type Middleware } from 'openapi-fetch'
import { session } from '@/lib/session'
import type { components, paths } from './schema'

export type Problem = components['schemas']['Problem']
export type SiteCapabilities = components['schemas']['SiteCapabilities']

// After the first 401 nothing more goes out until someone signs in again: the page shows sign-in once.
const signIn: Middleware = {
  onRequest() {
    if (session.get().state === 'signed-out') throw new Error('signed out: sign in again first')
  },
  onResponse({ response }) {
    if (response.status === 401) session.signedOut()
  },
}

// fetch is looked up on each call so tests can replace it.
export const api = createClient<paths>({ baseUrl: new URL('/api/v1', location.origin).href, fetch: (request) => globalThis.fetch(request) })
api.use(signIn)
