import { togglePrivacy, usePrivacy } from '../lib/privacy'
import { Switch } from './ui'

/** Privacy mode (lib/privacy.ts), in the sidebar footer and the phone's More sheet. ⇧P toggles it too (AppShell). */
export function PrivacyToggle() {
  const on = usePrivacy()
  return <Switch row className="privacy-toggle" checked={on} onCheckedChange={togglePrivacy} label="Blur email addresses" aria-keyshortcuts="Shift+P"
    title="⇧P. Hold ⇧ and point at an address, or hold ⇧ on a highlighted row, to read it." />
}
