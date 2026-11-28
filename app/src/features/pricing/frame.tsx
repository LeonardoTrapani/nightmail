import type { ReactNode } from 'react'
import { PublicHeader } from '../../components/PublicHeader'
import { SoundSwitch } from './eggs'

/** A price page as a scene (index.tsx; prerender.tsx paints the same before the app's code): it runs to the window's
 *  top edge, the same in either theme, with the site's bar laid over the wall (the public pages' own, on the room: the
 *  wordmark, the sections with Pricing the current one, the scene's sound switch beside the repository, and a quiet way
 *  in), a link past it to the board for a keyboard, and `end` its own footer (board.tsx, BoardEnd), the homepage's.
 *  (The scene's styles are board.css.) */
export function SceneFrame({ children, end }: { children: ReactNode; end: ReactNode }) {
  return <div className="price-page price-page--board">
    <a className="skip-link" href="#price-main">Skip to the comparison</a>
    <PublicHeader section="pricing" tone="room" extra={<SoundSwitch />} />
    <main className="price-main" id="price-main" tabIndex={-1}>{children}</main>
    {end}
  </div>
}
