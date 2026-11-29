import { useEffect, type ReactNode } from 'react'
import { productName } from '../../../../api/src/brand'
import type { Wait } from '../../lib/countdown'
import { TITLE } from './tv/said'
import { TvHome } from './tv/tv'

/** What the page's button does: signs a visitor in (Get started), or opens the dashboard for someone signed in. */
export type HomeStart = { signedIn: true } | { signedIn: false; onSignIn: () => void; onSignInIntent: (event: { button: number; pointerType: string }) => void; busy: boolean; waitUntil: Wait | null }
export type HomeProps = { start: HomeStart; notice?: ReactNode }

// The homepage, signed in or out: a television playing what email costs, then what else the
// product is along the same table (tv/tv.tsx).
export function HomePage(props: HomeProps) {
  const signedIn = props.start.signedIn
  useEffect(() => { document.title = `${productName.toLowerCase()} · ${TITLE}` }, [])
  // A visitor's first screen after signing in: fetch its code while they read, so it is already cached on return.
  // (Signed in, Overview's code and data load only when the button is about to be pressed.) When the browser is idle,
  // so it does not take the picture's bandwidth.
  useEffect(() => {
    if (signedIn) return
    const load = () => void import('../onboarding').catch(() => {})
    if (typeof requestIdleCallback === 'function') { const idle = requestIdleCallback(load, { timeout: 4000 }); return () => cancelIdleCallback(idle) }
    const timer = setTimeout(load, 2500)
    return () => clearTimeout(timer)
  }, [signedIn])
  return <TvHome {...props} />
}
