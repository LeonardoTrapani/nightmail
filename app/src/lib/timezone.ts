import { useSyncExternalStore } from 'react'
import { readStorage, writeStorage } from './storage'

// Viewer time zone preference: Local (browser's Intl zone, default) or UTC, remembered per browser.
// Read synchronously on load and mirrored to data-timezone by public/theme.js before the first paint so nothing
// re-renders from one zone to the other after load.
export type TimeZoneMode = 'local' | 'utc'

const storageKey = 'nightmail.timezone'
const listeners = new Set<() => void>()
const parseMode = (value: string | null): TimeZoneMode => value === 'utc' ? 'utc' : 'local'
const saved = () => parseMode(readStorage(storageKey))
let mode: TimeZoneMode = saved()

function publish() {
  if (typeof document !== 'undefined') document.documentElement.dataset.timezone = mode
  for (const listener of listeners) listener()
}
const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener) } }

if (typeof window !== 'undefined') {
  publish()
  window.addEventListener('storage', event => {
    if (event.key === storageKey || event.key === null) { mode = saved(); publish() }
  })
}

export const getTimeZoneMode = (): TimeZoneMode => mode

export function setTimeZoneMode(next: TimeZoneMode) {
  if (next === mode) return
  mode = next
  writeStorage(storageKey, next)
  publish()
}

export const toggleTimeZone = () => setTimeZoneMode(mode === 'utc' ? 'local' : 'utc')

export const useTimeZone = (): TimeZoneMode => useSyncExternalStore(subscribe, getTimeZoneMode)

const shortZoneFormat = new Intl.DateTimeFormat('en-US', { timeZoneName: 'short' })

/** The viewer's short local zone name at `at` (e.g. "PST", "PDT", "GMT+1"), via Intl. */
export function localZoneName(at?: string | number | Date): string {
  const parsed = at === undefined ? new Date() : at instanceof Date ? at : new Date(at)
  const target = Number.isNaN(parsed.getTime()) ? new Date() : parsed
  const part = shortZoneFormat.formatToParts(target).find(item => item.type === 'timeZoneName')?.value
  return part || 'Local'
}

/** The short label for the zone currently shown at `at`: "UTC" in UTC mode, or the viewer's short local zone name (e.g. "PST", "PDT"). */
export const zoneName = (at?: string | number | Date, override?: TimeZoneMode): string =>
  (override ?? mode) === 'utc' ? 'UTC' : localZoneName(at)

const resolvedIanaZone = () => {
  try { return shortZoneFormat.resolvedOptions().timeZone } catch { return '' }
}
const shortGenericFormat = (() => {
  try { return new Intl.DateTimeFormat('en-US', { timeZoneName: 'shortGeneric' }) } catch { return null }
})()

/**
 * DST-neutral zone label for column headers: "UTC" in UTC mode; in Local mode, a compact generic abbreviation via
 * `shortGeneric` (e.g. "PT", "ET"), "UTC" if the browser zone itself is UTC, or "Local" where `shortGeneric` is
 * unsupported or yields a GMT-offset / multi-word location string.
 */
export function headerZoneName(override?: TimeZoneMode): string {
  if ((override ?? mode) === 'utc') return 'UTC'
  const iana = resolvedIanaZone()
  if (iana === 'UTC' || iana === 'Etc/UTC') return 'UTC'
  const part = shortGenericFormat?.formatToParts(new Date()).find(item => item.type === 'timeZoneName')?.value ?? ''
  if (/^[A-Z]{2,5}$/.test(part) && !/^GMT/.test(part)) return part
  return 'Local'
}

/** The `timeZone` option for Intl.DateTimeFormat: 'UTC' in UTC mode, undefined (browser's local zone) in Local mode. */
export const activeTimeZone = (override?: TimeZoneMode): string | undefined =>
  (override ?? mode) === 'utc' ? 'UTC' : undefined