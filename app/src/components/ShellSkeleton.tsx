import { useCompactShell } from '../lib/media'
import { NightmailWordmark } from './NightmailLogo'
import { SidebarSkeleton } from './ShellSidebar'
import { Skeleton } from './ui'

// The dashboard's frame while the session is still being checked, for a browser that opened the dashboard last time
// (data/context.tsx), at the sizes AppShell gives it (styles/app.css, the shell): from 900 px the sidebar beside the panel
// and its bar, below it the bar, the tabs' row and the panel. The dashboard arrives into the place already kept for it
// instead of replacing a spinner.
const tabs = [56, 32, 80, 72, 64, 40, 60, 56]
export function ShellSkeleton() {
  const compact = useCompactShell()
  if (!compact) return <div className="app-shell shell-skeleton" role="status" aria-label="Loading">
    <SidebarSkeleton />
    <div className="app-panel" aria-hidden="true">
      <div className="topbar" />
      <div className="page-surface" />
    </div>
  </div>
  return <div className="app-shell shell-skeleton app-shell--compact" role="status" aria-label="Loading">
    <header className="topbar" aria-hidden="true">
      <span className="wordmark"><NightmailWordmark /></span>
      <span className="topbar__divider" />
      <div className="topbar__context"><Skeleton width={120} /></div>
      <div className="topbar__end"><Skeleton width={56} /></div>
    </header>
    <div className="app-panel" aria-hidden="true">
      <div className="app-tabs"><div className="app-tabs__list">{tabs.map((width, index) => <Skeleton key={index} width={width} />)}</div></div>
      <div className="page-surface" />
    </div>
  </div>
}
