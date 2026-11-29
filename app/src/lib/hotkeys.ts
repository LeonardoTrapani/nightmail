import { useEffect, useRef } from 'react'
import { isMac } from './media'

// Single-key shortcuts (⇧N, ⇧P, J and K…) stay out of the way while text is typed: in a field, a select, an editable
// region (contenteditable, inherited by its children) or a code editor.
const fields = 'input, textarea, select, .cm-editor'
export const isTyping = (target: EventTarget | null) =>
  (target instanceof HTMLElement && target.isContentEditable) || (target instanceof Element && Boolean(target.closest(fields)))

/** ⌘ on a Mac, Ctrl elsewhere. */
export const modPressed = (event: { metaKey: boolean; ctrlKey: boolean }) => isMac ? event.metaKey : event.ctrlKey

export type HotkeyOptions = { enabled?: boolean; shift?: boolean; mod?: boolean; alt?: boolean; whileTyping?: boolean }

/** Runs `handler` when `key` (any case) is pressed with exactly the modifiers asked for (`mod`: ⌘ on a Mac, Ctrl
 *  elsewhere), not repeating, not already handled and, unless `whileTyping`, not while typing. */
export function useHotkey(key: string, handler: (event: KeyboardEvent) => void, { enabled = true, shift = false, mod = false, alt = false, whileTyping = false }: HotkeyOptions = {}) {
  const latest = useRef(handler)
  useEffect(() => { latest.current = handler })
  useEffect(() => {
    if (!enabled) return
    const wanted = key.toLowerCase()
    const onKey = (event: KeyboardEvent) => {
      if (event.repeat || event.defaultPrevented || event.isComposing || event.key.toLowerCase() !== wanted) return
      if (event.shiftKey !== shift || event.altKey !== alt || modPressed(event) !== mod || (isMac ? event.ctrlKey : event.metaKey)) return
      if (!whileTyping && isTyping(event.target)) return
      event.preventDefault()
      latest.current(event)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [enabled, key, shift, mod, alt, whileTyping])
}
