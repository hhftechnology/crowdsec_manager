import { expect, test } from 'vitest'
import { waitFor } from './answers'

test('the wait is said in minutes or hours, rounded up, and never as less than a minute', () => {
  expect(waitFor(5)).toBe('Try again in 1 minute.')
  expect(waitFor(Number.NaN)).toBe('Try again in 1 minute.')
  expect(waitFor(61)).toBe('Try again in 2 minutes.')
  expect(waitFor(89 * 60)).toBe('Try again in 89 minutes.')
  expect(waitFor(3 * 3600)).toBe('Try again in 3 hours.')
})
