import { Field, Input } from './ui'
import { clockTime, date, utcDate, zoneName } from '../lib/format'
import { useTimeZone } from '../lib/timezone'

// A send time, for a campaign or a single email: entered and stored in UTC; displayed in the viewer's chosen time zone.
export const utcLabel = (value: string) => `${utcDate(value, { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' })}, ${utcDate(value, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })} UTC`
export const scheduledLabel = (value: string) => `${date(value, { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' })}, ${clockTime(value)} ${zoneName(value)}`
export const parseUtc = (value: string) => value ? new Date(`${value}:00Z`) : null
/** A stored send time as the field's UTC value, whatever offset it was written with (a self-hosted database may answer in its own time zone). */
export const utcField = (value: string) => { const at = new Date(value); return Number.isNaN(at.getTime()) ? value.slice(0, 16) : at.toISOString().slice(0, 16) }
/** What's wrong with a send time, or ''. Campaigns schedule up to a year ahead, single emails up to 30 days. */
export function scheduleError(value: string, days = 365) {
  const parsed = parseUtc(value)
  if (!parsed || Number.isNaN(parsed.getTime())) return 'Date and time: choose when to send.'
  if (parsed.getTime() <= Date.now()) return `Date and time: that time has passed. It is now ${utcLabel(new Date().toISOString())}.`
  if (parsed.getTime() > Date.now() + days * 86_400_000) return days === 365 ? 'Date and time: pick a time within a year.' : `Date and time: pick a time within ${days} days.`
  return ''
}
export function ScheduleField({ value, onChange, error, disabled, id, showLocal = false }: { value: string; onChange: (value: string) => void; error?: string; disabled?: boolean; id: string; showLocal?: boolean }) {
  const mode = useTimeZone()
  const parsed = showLocal && mode === 'local' ? parseUtc(value) : null
  const hint = parsed && !Number.isNaN(parsed.getTime()) ? scheduledLabel(parsed.toISOString()) : undefined
  return <Field label="Date and time (UTC)" htmlFor={id} error={error} hint={hint}><Input id={id} type="datetime-local" value={value} aria-invalid={Boolean(error) || undefined} onChange={event => onChange(event.target.value)} disabled={disabled} /></Field>
}
