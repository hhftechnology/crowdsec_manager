import { renderHook, act } from '@testing-library/react'
import { expect, test } from 'vitest'
import { useMenu } from './menu'

const ctrlB = (target: EventTarget = document.body) => {
  const e = new KeyboardEvent('keydown', { key: 'b', ctrlKey: true, bubbles: true, cancelable: true })
  target.dispatchEvent(e)
  return e
}

test('menu closes to icons and is remembered', () => {
  const first = renderHook(() => useMenu())
  expect(first.result.current.closed).toBe(false)
  act(() => first.result.current.toggle())
  expect(first.result.current.closed).toBe(true)
  expect(localStorage.getItem('csm-menu')).toBe('closed')
  first.unmount()
  const again = renderHook(() => useMenu())
  expect(again.result.current.closed).toBe(true)
})

test('Ctrl B closes and opens the menu', () => {
  const { result } = renderHook(() => useMenu())
  let e!: KeyboardEvent
  act(() => { e = ctrlB() })
  expect(result.current.closed).toBe(true)
  expect(e.defaultPrevented).toBe(true)
  act(() => { ctrlB() })
  expect(result.current.closed).toBe(false)
})

test('Ctrl B is ignored while typing in a field', () => {
  const { result } = renderHook(() => useMenu())
  for (const tag of ['input', 'textarea', 'select']) {
    const field = document.body.appendChild(document.createElement(tag))
    let e!: KeyboardEvent
    act(() => { e = ctrlB(field) })
    expect(result.current.closed).toBe(false)
    expect(e.defaultPrevented).toBe(false)
    field.remove()
  }
  const editable = document.body.appendChild(document.createElement('div'))
  editable.contentEditable = 'true'
  act(() => { ctrlB(editable) })
  expect(result.current.closed).toBe(false)
  editable.remove()
})

test('one Ctrl B is one change, however many parts use the menu', () => {
  const a = renderHook(() => useMenu())
  renderHook(() => useMenu())
  act(() => { ctrlB() })
  expect(a.result.current.closed).toBe(true)
})
