import { useId, type KeyboardEvent } from 'react'
import { headerZoneName, localZoneName, setTimeZoneMode, useTimeZone, type TimeZoneMode } from '../lib/timezone'

const choices: readonly { value: TimeZoneMode; label: string }[] = [
  { value: 'local', label: 'Local' },
  { value: 'utc', label: 'UTC' },
]

/** Time zone preference (lib/timezone.ts), in More's footer and the phone's More sheet alongside Blur email addresses. */
export function TimeZoneToggle() {
  const mode = useTimeZone()
  const labelId = useId()
  const localZone = localZoneName()
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const keys = ['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End']
    if (!keys.includes(event.key)) return
    event.preventDefault()
    const next: TimeZoneMode = event.key === 'Home' ? 'local' : event.key === 'End' ? 'utc' : mode === 'local' ? 'utc' : 'local'
    setTimeZoneMode(next)
    const buttons = event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="radio"]')
    buttons[next === 'local' ? 0 : 1]?.focus()
  }
  return <div className="timezone-toggle">
    <span id={labelId} className="timezone-toggle__label">Time zone</span>
    <div className="timezone-toggle__choices" role="radiogroup" aria-labelledby={labelId} onKeyDown={onKeyDown}>
      {choices.map(choice => <button key={choice.value} type="button" role="radio" aria-checked={mode === choice.value}
        tabIndex={mode === choice.value ? 0 : -1} className="timezone-toggle__option"
        title={choice.value === 'local' ? `Local (${localZone})` : 'Coordinated Universal Time'}
        onClick={() => setTimeZoneMode(choice.value)}>{choice.label}</button>)}
    </div>
  </div>
}

/** Table column header carrying a DST-neutral zone label (e.g. "Time · PT", "Time · Local", or "Time · UTC"). */
export function ZoneHeader({ prefix }: { prefix: string }) {
  const mode = useTimeZone()
  return <span className="zone-header">{prefix} · {headerZoneName(mode)}</span>
}