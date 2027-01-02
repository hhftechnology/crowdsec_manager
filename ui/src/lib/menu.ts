import { useEffect, useSyncExternalStore } from 'react'

// Closed means the 56px row of icons. The choice is kept in this browser.
const key = 'csm-menu'
const listeners = new Set<() => void>()
const read = () => localStorage.getItem(key) === 'closed'
const subscribe = (l: () => void) => {
  listeners.add(l)
  return () => { listeners.delete(l) }
}
const toggle = () => {
  if (read()) localStorage.removeItem(key)
  else localStorage.setItem(key, 'closed')
  for (const l of listeners) l()
}

/** Someone typing in a field wants Ctrl B for the field, not for the menu. */
const typing = (t: EventTarget | null) => t instanceof HTMLElement && (t.isContentEditable || t.contentEditable === 'true' || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName))

const onKey = (e: KeyboardEvent) => {
  if (e.key.toLowerCase() !== 'b' || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || typing(e.target)) return
  e.preventDefault()
  toggle()
}
// One listener however many parts use the menu, or one Ctrl B would close and open it again.
let users = 0

export function useMenu() {
  const closed = useSyncExternalStore(subscribe, read)
  useEffect(() => {
    if (users++ === 0) document.addEventListener('keydown', onKey)
    return () => {
      if (--users === 0) document.removeEventListener('keydown', onKey)
    }
  }, [])
  return { closed, toggle }
}
