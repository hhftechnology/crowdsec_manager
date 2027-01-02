import type { Page, Route } from '@playwright/test'

// A manager with one admin, two sites and one of them offline. Setup is needed until it is done once.
export const serve = async (page: Page) => {
  const state = { needed: true, signedIn: false, code: 'ABCDE-FGHIJ-KLMNO-PQRST', name: '', password: '' }
  const json = (route: Route, status: number, body?: unknown) => route.fulfill({ status, contentType: 'application/json', body: body === undefined ? '' : JSON.stringify(body) })
  await page.route('**/api/v1/**', async (route) => {
    const r = route.request()
    const path = new URL(r.url()).pathname.replace('/api/v1', '')
    const key = `${r.method()} ${path}`
    const body = r.postData() ? JSON.parse(r.postData() ?? '{}') : {}
    if (key === 'GET /setup') return json(route, 200, { needed: state.needed })
    if (key === 'POST /setup') {
      if (!state.needed) return json(route, 409, { code: 'setup_done', message: 'An admin exists already.' })
      if (body.code !== state.code) return json(route, 403, { code: 'setup_code', message: 'Wrong code.' })
      Object.assign(state, { needed: false, signedIn: true, name: body.name, password: body.password })
      return json(route, 201, { name: body.name, role: 'admin' })
    }
    if (key === 'POST /session') {
      if (body.name !== state.name || body.password !== state.password) return json(route, 401, { code: 'sign_in_failed', message: 'No.' })
      state.signedIn = true
      return json(route, 204)
    }
    if (!state.signedIn) return json(route, 401, { code: 'signed_out', message: 'Sign in.' })
    if (key === 'DELETE /session') {
      state.signedIn = false
      return json(route, 204)
    }
    if (key === 'GET /me') return json(route, 200, { name: state.name, role: 'admin' })
    if (key === 'GET /system/version') return json(route, 200, { version: '3.0.0', commit: 'a1b2c3d' })
    if (key === 'GET /system/capabilities') return json(route, 200, { sites: [
      { id: 'harbor', name: 'Harbor', online: true, setup: 'independent', reached_by: 'docker', proxies: [] },
      { id: 'office', name: 'Office', online: false, setup: 'independent', reached_by: 'helper', proxies: [] },
    ] })
    if (key === 'GET /events') return route.fulfill({ status: 200, contentType: 'text/event-stream', body: '' })
    return json(route, 404, { code: 'not_found', message: 'Not found.' })
  })
  return state
}
