import { Component, useEffect, useRef, useState, type ErrorInfo, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { ChevronDown, MessageCircleQuestionMark, X } from 'lucide-react'
import { chunk } from '../lib/preloadable'
import { usePhone } from '../lib/media'
import { isTyping } from '../lib/hotkeys'
import { readStorage, removeStorage, writeStorage } from '../lib/storage'
import { Button, Icon, IconButton } from './ui'
import { NightmailMark } from './NightmailLogo'
import { productName } from '../../../api/src/brand'

// The support chat's Help controls and the panel's host, in the dashboard shell (AppShell) and on Get started, which has no
// shell (onboarding). Help is the launcher in the page's bottom-right corner (SupportLauncher), on every signed-in page of a
// hosted workspace; the chat docks right above it. The panel's code loads once the page is idle (hover, focus or press warms it sooner); the
// conversation and its transport start when Help opens.
//
// Where it runs: every hosted workspace talks to the live support Worker; a self-hosted installation has no Help. Help is
// the only way to reach support from the dashboard: what the chat can't take goes to the team as a ticket.
// ?support=demo (kept for the browser session; ?support=off clears it) gets the scripted demo conversation, in development
// and for Nightmail staff only. ?support=<conversationId> opens the panel on that chat conversation; an email conversation
// continues by email, so Help opens a conversation of its own instead.
const panel = chunk(() => import('../features/support'))
const Panel = panel.page(module => module.SupportPanel)
const modeKey = 'nightmail.support'
export type SupportMode = 'demo' | 'live'

function readMode(hosted: boolean, staff: boolean) {
  const param = new URLSearchParams(window.location.search).get('support')
  const demoAllowed = import.meta.env.DEV || staff
  if (param === 'demo' && demoAllowed) writeStorage(modeKey, 'demo', 'session')
  if (param === 'off' || !demoAllowed) removeStorage(modeKey, 'session')
  // Without session storage the parameter still applies to this load.
  const demo = demoAllowed && (param === 'demo' || readStorage(modeKey, 'session') === 'demo')
  const mode: SupportMode | null = demo ? 'demo' : hosted ? 'live' : null
  return { mode, resume: mode === 'live' && param?.startsWith('conv_') ? param : null }
}

// Whether Help's launcher is on screen, known while the shell first renders (before its page reads it): Overview's Latest
// emails fits its rows above the room every page keeps for it (features/overview/latest.ts).
let launcherShown = false
export const supportLauncherShown = () => launcherShown

export type SupportChat = ReturnType<typeof useSupportChat>
export function useSupportChat({ hosted, staff }: { hosted: boolean; staff: boolean }) {
  const [{ mode, resume }] = useState(() => { const read = readMode(hosted, staff); launcherShown = Boolean(read.mode); return read })
  const [open, setOpen] = useState(Boolean(resume))
  const [used, setUsed] = useState(Boolean(resume))
  const [unread, setUnread] = useState(false)
  // The panel's code loads when the page is idle, so Help opens at once even on a first tap (a touch has no hover).
  useEffect(() => {
    if (!mode) return
    const load = () => { void panel.preload().catch(() => {}) }
    if (typeof requestIdleCallback === 'function') { const idle = requestIdleCallback(load, { timeout: 5000 }); return () => cancelIdleCallback(idle) }
    const timer = setTimeout(load, 2000)
    return () => clearTimeout(timer)
  }, [mode])
  return { mode, resume, open, used, unread, setUnread, preload: () => { void panel.preload().catch(() => {}) },
    setOpen: (next: boolean) => { if (next) setUsed(true); setOpen(next) } }
}

// What makes a control the chat's Help: it toggles the panel, warms its code first, and a dot marks a reply that arrived
// while the chat was closed. The corner's launcher (below); More on a phone or tablet, ⌘K and Get started's workspace
// menu open the chat too.
export function supportTriggerProps(chat: SupportChat) {
  return { id: 'support-trigger', className: 'support-trigger', 'aria-haspopup': 'dialog' as const, 'aria-expanded': chat.open, 'aria-controls': chat.used ? 'support-panel' : undefined,
    'aria-description': chat.unread && !chat.open ? 'New reply' : undefined, 'data-unread': chat.unread || undefined,
    onPointerEnter: chat.preload, onFocus: chat.preload, onPointerDown: chat.preload, onClick: () => chat.setOpen(!chat.open) }
}

// Help in the page's bottom-right corner: a primary button with Help's glyph and the word Help, raised on the popover
// shadow, the same width in every state. The panel docks above it and grows out of it; while it is open the glyph turns
// into a chevron that folds it away. Its name stays Help (aria-expanded says whether the chat is open), "Help, new reply"
// while a reply waits. It comes after the page in the document, so Tab reaches it after the page's own controls, and the
// open panel right after it.
export function SupportLauncher({ chat }: { chat: SupportChat }) {
  return <Button {...supportTriggerProps(chat)} aria-description={undefined} className="support-trigger support-launcher" variant="primary" aria-label={chat.unread && !chat.open ? 'Help, new reply' : 'Help'}>
    <span className="support-launcher__icons" aria-hidden="true"><Icon icon={MessageCircleQuestionMark} size="lg" /><Icon icon={ChevronDown} size="lg" /></span>
    <span className="support-launcher__label">Help</span>
  </Button>
}

export function SupportHost({ chat }: { chat: SupportChat }) {
  const { pathname } = useLocation()
  const phone = usePhone()
  // On a phone the sheet covers the page, so going to another page closes it; the conversation stays for next time.
  const page = useRef(pathname)
  useEffect(() => { if (page.current !== pathname) { page.current = pathname; if (phone) chat.setOpen(false) } }, [pathname, phone])
  // Escape also closes it from the page (the panel handles its own), unless focus is in a field or something else that
  // Escape belongs to: an open dialog, menu or picker.
  useEffect(() => {
    if (!chat.open) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return
      const focused = document.activeElement
      if (focused?.closest('#support-panel') || isTyping(focused)) return
      if (document.querySelector('[role="dialog"][aria-modal="true"], [role="alertdialog"], [role="menu"], [role="listbox"]')) return
      chat.setOpen(false)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [chat.open])
  if (!chat.mode || !chat.used) return null
  return <SupportErrorBoundary open={chat.open} phone={phone} onClose={() => chat.setOpen(false)}>
    {attempt => <Panel key={attempt} mode={chat.mode!} resume={chat.resume} open={chat.open} onClose={() => chat.setOpen(false)} onUnread={chat.setUnread} />}
  </SupportErrorBoundary>
}

// Isolates any render or chunk failure inside the support panel so it never takes down the dashboard.
class SupportErrorBoundary extends Component<{ open: boolean; phone: boolean; onClose: () => void; children: (attempt: number) => ReactNode }, { failed: boolean; attempt: number }> {
  state = { failed: false, attempt: 0 }
  static getDerivedStateFromError() { return { failed: true } }
  componentDidCatch(_error: Error, _info: ErrorInfo) { /* Contained in the panel; never bubble to AppErrorBoundary. */ }
  private retry = () => {
    window.dispatchEvent(new CustomEvent('nightmail:support-reset'))
    this.setState(s => ({ failed: false, attempt: s.attempt + 1 }))
  }
  render() {
    if (!this.state.failed) return this.props.children(this.state.attempt)
    const { open, phone, onClose } = this.props
    if (!open) return null
    return <>
      {phone && <div className="support-overlay" data-open="" aria-hidden="true" onClick={onClose} />}
      <section id="support-panel" className={phone ? 'support-panel support-panel--sheet support-panel--error' : 'support-panel support-panel--error'} role="dialog" aria-modal="false" aria-labelledby="support-title" data-open="">
        <header className="support-panel__header">
          <NightmailMark className="support-panel__mark" size={18} />
          <div className="support-panel__heading"><h2 id="support-title">{productName} Support</h2></div>
          <div className="support-panel__actions"><IconButton label="Close" onClick={onClose}><X size={16} /></IconButton></div>
        </header>
        <div className="support-error" role="alert">
          <p>Support couldn’t load.</p>
          <Button size="sm" onClick={this.retry}>Retry</Button>
        </div>
      </section>
    </>
  }
}
