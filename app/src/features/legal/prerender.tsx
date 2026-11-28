import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter, Route, Routes } from 'react-router'
import { VisitorData } from '../../data/context'
import { themeSwitches } from '../../lib/painted-theme'
import { StaticTheme } from '../../lib/theme'
import { LegalPage } from '.'

// A legal page as the app draws it for a visitor, as HTML (app/site-pages.ts paints it in the page's own file,
// #page-shell) before any of the app's code, which takes this one's place once it's up (index.tsx, useShellTakeover).
// Rendered in Node at build time, with the data contexts as a visitor's page has them (no session: the bar's action is
// Get started): nothing here may need a browser or the API. The page is the same in either theme but for its theme
// switch, which is drawn for each (lib/painted-theme.ts).
export function renderLegalShell(path: string): string {
  const [light, dark] = (['light', 'dark'] as const).map(theme => renderToStaticMarkup(<VisitorData><StaticTheme theme={theme}>
    <MemoryRouter initialEntries={[path]}><Routes><Route path="/legal/:doc?" element={<LegalPage />} /></Routes></MemoryRouter>
  </StaticTheme></VisitorData>))
  return themeSwitches(light!, dark!, path)(light!)
}
