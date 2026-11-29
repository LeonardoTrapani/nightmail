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

export const number = (value: number | undefined | null) => value == null || !Number.isFinite(value) ? '—' : numberFormat().format(value)
export const percent = (value: number, digits = 2) => numberFormat({ style: 'percent', minimumFractionDigits: digits, maximumFractionDigits: digits }).format(value)
export function date(value: string | null | undefined, options?: Intl.DateTimeFormatOptions) {
  if (!value) return '—'
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return '—'
  return dateFormat(options ?? { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' }).format(parsed)
}
/** A file or mailbox size in binary units: 512 B, 1.5 KB, 12.0 MB. */
export const fileSize = (bytes: number) => bytes < 1024 ? `${number(bytes)} B` : bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`
export const time = (value: string) => date(value, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZone: 'UTC' })
export function shortDateTime(value: string) {
  const sameYear = new Date(value).getUTCFullYear() === new Date().getUTCFullYear()
  return date(value, { month: 'short', day: 'numeric', ...(sameYear ? {} : { year: 'numeric' }), hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: 'UTC' })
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
/** Concise local clock time ("4:54 pm") for near-term waiting estimates. */
export function localTime(value: string | null | undefined) {
  if (!value) return '—'
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return '—'
  return dateFormat({ hour: 'numeric', minute: '2-digit' }).format(parsed).toLowerCase()
}
