import createClient, { type Middleware } from 'openapi-fetch'
import { session } from '@/lib/session'
import type { components, paths } from './schema'

export type Problem = components['schemas']['Problem']
export type SiteCapabilities = components['schemas']['SiteCapabilities']

// The routes that answer before sign-in. A 401 there is a wrong password, not a session that ended.
const beforeSignIn = new Set(['/setup', '/session'])
const before = (schemaPath: string, method: string) => beforeSignIn.has(schemaPath) && method !== 'DELETE'

// After the first 401 nothing more goes out until someone signs in again: the page shows sign-in once.
const signIn: Middleware = {
  onRequest({ schemaPath, request }) {
    if (session.get().state === 'signed-out' && !before(schemaPath, request.method)) throw new Error('signed out: sign in again first')
  },
  onResponse({ response, schemaPath, request }) {
    if (response.status === 401 && !before(schemaPath, request.method)) session.signedOut()
  },
}

// fetch is looked up on each call so tests can replace it.
export const api = createClient<paths>({ baseUrl: new URL('/api/v1', location.origin).href, fetch: (request) => globalThis.fetch(request) })
api.use(signIn)
