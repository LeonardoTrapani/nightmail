import { activeTimeZone, getTimeZoneMode, headerZoneName, zoneName } from './timezone'

export { headerZoneName, zoneName }

// One formatter per set of options, kept: building an Intl formatter costs far more than formatting with it, and a
// table formats every cell on each render. The options come from this module and its callers' literals, so the maps
// stay as small as the code's distinct formats.
const numberFormats = new Map<string, Intl.NumberFormat>(), dateFormats = new Map<string, Intl.DateTimeFormat>()
const numberFormat = (options?: Intl.NumberFormatOptions) => {
  const key = JSON.stringify(options ?? {})
  let format = numberFormats.get(key)
  if (!format) numberFormats.set(key, format = new Intl.NumberFormat('en-US', options))
  return format
}
const dateFormat = (options: Intl.DateTimeFormatOptions) => {
  const key = JSON.stringify(options)
  let format = dateFormats.get(key)
  if (!format) dateFormats.set(key, format = new Intl.DateTimeFormat('en-US', options))
  return format
}
const relativeFormat = new Intl.RelativeTimeFormat('en-US', { numeric: 'auto' })

const withZone = (options: Intl.DateTimeFormatOptions): Intl.DateTimeFormatOptions => {
  if ('timeZone' in options) return options
  const tz = activeTimeZone()
  return tz ? { ...options, timeZone: tz } : options
}
const toDate = (value: string | number | Date | null | undefined) => {
  if (value === null || value === undefined || value === '') return null
  const parsed = value instanceof Date ? value : new Date(value)
  return Number.isNaN(parsed.getTime()) ? null : parsed
}
const calendarParts = (d: Date, utc: boolean) => utc
  ? [d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()] as const
  : [d.getFullYear(), d.getMonth(), d.getDate()] as const

export const number = (value: number | undefined | null) => value == null || !Number.isFinite(value) ? '—' : numberFormat().format(value)
export const percent = (value: number, digits = 2) => numberFormat({ style: 'percent', minimumFractionDigits: digits, maximumFractionDigits: digits }).format(value)

/** Formats a date or timestamp in the viewer's chosen time zone unless `options.timeZone` is explicitly passed. */
export function date(value: string | null | undefined, options?: Intl.DateTimeFormatOptions) {
  const parsed = toDate(value)
  if (!parsed) return '—'
  return dateFormat(withZone(options ?? { month: 'short', day: 'numeric', year: 'numeric' })).format(parsed)
}

/** Formats a date or timestamp explicitly in UTC (for UTC-defined boundaries and buckets). */
export function utcDate(value: string | null | undefined, options?: Intl.DateTimeFormatOptions) {
  return date(value, { ...(options ?? { month: 'short', day: 'numeric', year: 'numeric' }), timeZone: 'UTC' })
}

/** A file or mailbox size in binary units: 512 B, 1.5 KB, 12.0 MB. */
export const fileSize = (bytes: number) => bytes < 1024 ? `${number(bytes)} B` : bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`

/** 24-hour clock with seconds ("14:32:05") in the viewer's chosen time zone. */
export const time = (value: string) => date(value, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })

/** 24-hour clock with seconds ("14:32:05") explicitly in UTC. */
export const utcTime = (value: string) => date(value, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZone: 'UTC' })

/** 24-hour clock without seconds ("14:32") in the viewer's chosen time zone. */
export const clockTime = (value: string | number) => date(typeof value === 'number' ? new Date(value).toISOString() : value, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })

/** Whether two instants fall on the same calendar year in the viewer's chosen time zone. */
export function sameYear(a: string | number | Date, b: string | number | Date = Date.now()): boolean {
  const da = toDate(a), db = toDate(b)
  if (!da || !db) return false
  const utc = getTimeZoneMode() === 'utc'
  return calendarParts(da, utc)[0] === calendarParts(db, utc)[0]
}

/** Whether two instants fall on the same calendar day in the viewer's chosen time zone. */
export function sameDay(a: string | number | Date, b: string | number | Date = Date.now()): boolean {
  const da = toDate(a), db = toDate(b)
  if (!da || !db) return false
  const utc = getTimeZoneMode() === 'utc'
  const [ay, am, ad] = calendarParts(da, utc), [by, bm, bd] = calendarParts(db, utc)
  return ay === by && am === bm && ad === bd
}

/** A stable YYYY-MM-DD key for grouping items by day in the viewer's chosen time zone. */
export function dayKey(value: string | number | Date): string {
  const d = toDate(value)
  if (!d) return ''
  const [y, m, day] = calendarParts(d, getTimeZoneMode() === 'utc')
  return `${y}-${String(m + 1).padStart(2, '0')}-${String(day).padStart(2, '0')}`
}

/** "Today", "Yesterday", "Mon, Nov 24", or "Nov 24, 2025" in the viewer's chosen time zone. */
export function dayLabel(value: string, now = Date.now()): string {
  const d = toDate(value)
  if (!d) return '—'
  if (sameDay(d, now)) return 'Today'
  const utc = getTimeZoneMode() === 'utc'
  const [y, m, day] = calendarParts(new Date(now), utc)
  const yesterday = utc ? new Date(Date.UTC(y, m, day - 1)) : new Date(y, m, day - 1)
  if (sameDay(d, yesterday)) return 'Yesterday'
  return date(value, sameYear(d, now) ? { weekday: 'short', month: 'short', day: 'numeric' } : { month: 'short', day: 'numeric', year: 'numeric' })
}

/** "Nov 24", or "Nov 24, 2025" when not in the current year of the viewer's chosen time zone. */
export function shortDate(value: string) {
  return date(value, { month: 'short', day: 'numeric', ...(sameYear(value) ? {} : { year: 'numeric' }) })
}

/** "Nov 24, 14:32" (or "Nov 24, 2025, 14:32") in the viewer's chosen time zone. */
export function shortDateTime(value: string) {
  return date(value, { month: 'short', day: 'numeric', ...(sameYear(value) ? {} : { year: 'numeric' }), hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
}

/** "Nov 24, 14:32 PST" or "Nov 24, 14:32 UTC" in the viewer's chosen time zone. */
export function shortDateTimeZoned(value: string | null | undefined) {
  const formatted = value ? shortDateTime(value) : '—'
  return formatted === '—' ? '—' : `${formatted} ${zoneName(value!)}`
}

/** "Nov 24, 2026 · 14:32:05 PST" or "Nov 24, 2026 · 14:32:05 UTC" for tooltips and full timestamps. */
export function dateTimeZoned(value: string | null | undefined) {
  if (!value || !toDate(value)) return '—'
  return `${date(value)} · ${time(value)} ${zoneName(value)}`
}

/** "Nov 24, 14:32:05 PST" or "Nov 24, 14:32:05 UTC" in the viewer's chosen time zone. */
export function fullDateTimeZoned(value: string | null | undefined) {
  if (!value || !toDate(value)) return '—'
  return `${date(value, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })} ${zoneName(value)}`
}

/** Compact timestamp for lists and cards: "14:32" today, "Nov 24" before that (or "Nov 24, 2025"), in the chosen zone. */
export function compactWhen(value: string, now = Date.now()) {
  if (!toDate(value)) return '—'
  return sameDay(value, now) ? clockTime(value) : shortDate(value)
}

export const label = (value: string) => value.replaceAll('_', ' ').replace(/^./, c => c.toUpperCase())
/** How long ago, the way tables say it: 5m, 3h, 2d. The column names the time, so no row repeats "ago". */
export function ago(value: string | null | undefined, now = Date.now()) {
  const at = Date.parse(value ?? '')
  if (!Number.isFinite(at)) return null
  const minutes = Math.max(0, Math.round((now - at) / 60_000))
  return minutes < 60 ? `${minutes}m` : minutes < 1440 ? `${Math.round(minutes / 60)}h` : `${Math.round(minutes / 1440)}d`
}
export function relativeTime(value: string | null | undefined, now = Date.now()) {
  const at = Date.parse(value ?? '')
  if (!Number.isFinite(at)) return '—'
  const ms = at - now
  const abs = Math.abs(ms)
  if (abs < 60_000) return ms >= 0 ? 'in under a minute' : 'just now'
  if (abs < 3_600_000) return relativeFormat.format(Math.round(ms / 60_000), 'minute')
  if (abs < 172_800_000) return relativeFormat.format(Math.round(ms / 3_600_000), 'hour')
  return relativeFormat.format(Math.round(ms / 86_400_000), 'day')
}
/** Approximate relative time with natural grammar ("in about 9 minutes", never "about in 9 minutes"). */
export function approxRelativeTime(value: string | null | undefined, now = Date.now()) {
  const text = relativeTime(value, now)
  if (text === '—' || text === 'in under a minute' || text === 'just now') return text
  if (text.startsWith('in ')) return `in about ${text.slice(3)}`
  return text
}
/** Concise clock time ("4:54 pm PST" in Local mode, "00:54 UTC" in UTC mode) for near-term waiting estimates. */
export function localTime(value: string | null | undefined) {
  const parsed = toDate(value)
  if (!parsed) return '—'
  if (getTimeZoneMode() === 'utc') return `${clockTime(value!)} UTC`
  return `${dateFormat({ hour: 'numeric', minute: '2-digit' }).format(parsed).toLowerCase()} ${zoneName(parsed)}`
}