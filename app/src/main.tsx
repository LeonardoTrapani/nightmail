import { lazy, StrictMode, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ApiProvider, RegionProvider } from './data/context'
import { ThemeProvider } from './lib/theme'
import { useTimeZone } from './lib/timezone'
import { ToastProvider } from './components/ui'
import { App } from './App'
import { watchScrollFades } from './components/ui/scroll-fade'
import { noteLandingLocation } from './data/landing-focus'
import { watchFocusRing } from './lib/focus'
import './styles/tokens.css'
import './styles/ui.css'
import './styles/app.css'

const DevAnnotations = import.meta.env.DEV ? lazy(() => import('./components/DevAnnotations')) : null

watchScrollFades()
watchFocusRing()
noteLandingLocation(window.location.pathname, window.location.search)

const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 30_000, gcTime: 30 * 60_000, refetchOnWindowFocus: false } } })
// Subscribing at the root re-renders the shell, routes, providers, and all portals (dialogs, sheets, tooltips, toasts)
// in place whenever the viewer switches Local <-> UTC or another tab changes nightmail.timezone.
function AppRoot() {
  useTimeZone()
  return <BrowserRouter><ThemeProvider><QueryClientProvider client={queryClient}><ToastProvider><ApiProvider><RegionProvider><App /></RegionProvider></ApiProvider></ToastProvider></QueryClientProvider>{DevAnnotations && <Suspense fallback={null}><DevAnnotations /></Suspense>}</ThemeProvider></BrowserRouter>
}
createRoot(document.getElementById('root')!).render(<StrictMode><AppRoot /></StrictMode>)
