import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { readStorage, writeStorage } from './storage'
import { isPublicPage } from '../../../api/src/docs/site-index'

type Theme = 'light' | 'dark'
const storageKey = 'nightmail.theme'
const ThemeContext = createContext<{ theme: Theme; toggleTheme: () => void } | null>(null)
const parseTheme = (value: string | null): Theme | null => value === 'light' || value === 'dark' ? value : null
const savedTheme = () => parseTheme(readStorage(storageKey))
function systemTheme(): Theme { return matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light' }

// The homepage ("/") has no theme switch: it is always in the system's theme, whatever the dashboard's switch chose
// (public/theme.js decides the same before the first paint). Everywhere else a saved choice wins over the system's.
export function ThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setPreference] = useState<Theme | null>(savedTheme)
  const [system, setSystem] = useState<Theme>(systemTheme)
  const { pathname } = useLocation()
  const home = pathname === '/'
  const theme = home ? system : preference ?? system

  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme
    document.documentElement.style.colorScheme = theme
    // Both theme-color tags (light and dark system themes) take the chosen theme's frame colour: the dashboard's deep
    // ground (tokens.css, --color-deep), or a public page's, as public/theme.js decides before the first paint.
    const dashboard = !isPublicPage(window.location.pathname)
    for (const meta of document.querySelectorAll('meta[name="theme-color"]')) meta.setAttribute('content', theme === 'dark' ? (dashboard ? '#080808' : '#111111') : dashboard ? '#FAFAFA' : '#EFEFEF')
  }, [theme, pathname])

  useEffect(() => {
    const media = matchMedia('(prefers-color-scheme: dark)')
    const onSystemChange = (event: MediaQueryListEvent) => setSystem(event.matches ? 'dark' : 'light')
    const onStorageChange = (event: StorageEvent) => {
      if (event.key === storageKey || event.key === null) setPreference(parseTheme(event.newValue))
    }
    media.addEventListener('change', onSystemChange)
    window.addEventListener('storage', onStorageChange)
    return () => {
      media.removeEventListener('change', onSystemChange)
      window.removeEventListener('storage', onStorageChange)
    }
  }, [])

  const toggleTheme = useCallback(() => {
    const next: Theme = theme === 'dark' ? 'light' : 'dark'
    // Every colour changes in one frame: transitions are off until the new theme has been painted (styles/app.css).
    const root = document.documentElement
    root.dataset.themeSwitch = ''
    requestAnimationFrame(() => requestAnimationFrame(() => { delete root.dataset.themeSwitch }))
    setPreference(next)
    writeStorage(storageKey, next)
  }, [theme])

  // (The same value until the theme changes: a navigation re-renders this, never everything that reads the theme.)
  const value = useMemo(() => ({ theme, toggleTheme }), [theme, toggleTheme])
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}

/** A fixed theme, for a page drawn at build time (features/legal/prerender.tsx): it reads no storage and switches nothing. */
export function StaticTheme({ theme, children }: { theme: Theme; children: ReactNode }) {
  return <ThemeContext.Provider value={{ theme, toggleTheme: () => {} }}>{children}</ThemeContext.Provider>
}

export function useTheme() {
  const context = useContext(ThemeContext)
  if (!context) throw new Error('ThemeProvider is required')
  return context
}
