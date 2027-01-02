import { tv } from 'tailwind-variants'
import { expect, it } from 'vitest'
import { cn } from '@/lib/cn'

// YADS adds its own names to Tailwind. If a new package version forgets them, both classes stay and the wrong one may win.
it('lets a later class win, also for the names of YADS', () => {
  const box = tv({ base: 'rounded-button shadow-low px-3', variants: { big: { true: 'px-4' } } })
  expect(box({ big: true, className: 'rounded-input shadow-high' })).toBe('px-4 rounded-input shadow-high')
  expect(cn('rounded-button px-3', 'rounded-input px-4')).toBe('rounded-input px-4')
})
