import { useSyncExternalStore } from 'react'
import { modPressed, useHotkey } from './hotkeys'
import { isMac } from './media'
import { readStorage, writeStorage } from './storage'

// UI notes mode (Nightmail staff with the operator role): while it is on, ⌘-click (Ctrl-click off a Mac) or a long press
// on a touch screen leaves a note on whatever is under it (features/ui-notes). Off, nothing of it is on the page and
// every click behaves normally. Remembered per browser; ⇧N or the account menu toggles it.
const KEY = 'nightmail.ui-notes'
const listeners = new Set<() => void>()
const read = () => readStorage(KEY) === 'on'
let on = typeof window !== 'undefined' && read()
const emit = () => { for (const listener of listeners) listener() }
const onStorage = (event: StorageEvent) => { if (event.key === KEY || event.key === null) { on = read(); emit() } }
export function setUiNotesMode(next: boolean) {
  on = next
  writeStorage(KEY, next ? 'on' : null) // This tab still follows the toggle when storage refuses it.
  emit()
}
export const toggleUiNotesMode = () => setUiNotesMode(!on)
function subscribe(listener: () => void) {
  if (!listeners.size) window.addEventListener('storage', onStorage)
  listeners.add(listener)
  return () => { listeners.delete(listener); if (!listeners.size) window.removeEventListener('storage', onStorage) }
}
const inert = () => () => {}
/** Whether the mode is on. Off, and nothing subscribed, unless `enabled` (the session may use UI notes). */
export const useUiNotesMode = (enabled: boolean) => useSyncExternalStore(enabled ? subscribe : inert, () => enabled && on, () => false)

export { isMac }
/** ⌘ on a Mac, Ctrl elsewhere: the key held to click an element for a note. */
export const notesModifier = modPressed
export const notesModifierLabel = isMac ? '⌘' : 'Ctrl'

/** ⇧N toggles the mode, unless you are typing. `onToggle` hears the new state. */
export function useUiNotesShortcut(enabled: boolean, onToggle: (on: boolean) => void) {
  useHotkey('n', () => { toggleUiNotesMode(); onToggle(on) }, { enabled, shift: true })
}
