import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import { Can, can } from './roles'
import { session } from './session'

test('each role may do what the roles below it may', () => {
  expect(can('viewer', 'viewer')).toBe(true)
  expect(can('viewer', 'operator')).toBe(false)
  expect(can('operator', 'operator')).toBe(true)
  expect(can('operator', 'admin')).toBe(false)
  expect(can('admin', 'operator')).toBe(true)
  expect(can(undefined, 'viewer')).toBe(false)
})

test('a viewer sees no buttons that need more', () => {
  session.signedIn({ name: 'Sam', role: 'viewer' })
  render(<><Can need="viewer"><button type="button">Export</button></Can><Can need="operator"><button type="button">Ban</button></Can><Can need="admin"><button type="button">Remove site</button></Can></>)
  expect(screen.getByRole('button', { name: 'Export' })).toBeTruthy()
  expect(screen.queryByRole('button', { name: 'Ban' })).toBeNull()
  expect(screen.queryByRole('button', { name: 'Remove site' })).toBeNull()
})

test('an admin sees them all', () => {
  session.signedIn({ name: 'Maya', role: 'admin' })
  render(<><Can need="operator"><button type="button">Ban</button></Can><Can need="admin"><button type="button">Remove site</button></Can></>)
  expect(screen.getAllByRole('button')).toHaveLength(2)
})
