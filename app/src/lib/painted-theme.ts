// A page drawn at build time (features/legal/prerender.tsx, features/docs/prerender.tsx) is the same in either theme but
// for its theme switch (components/ThemeToggle.tsx: a moon or a sun, and what it says it does). The switch is drawn for
// each theme, and the painted page's CSS shows the one for the theme public/theme.js chose (app/site-pages.ts).

const SWITCH = /<button [^>]*class="[^"]*\btheme-toggle\b[^"]*"[^>]*>[\s\S]*?<\/button>/

/** `light` and `dark`: one page drawn in each theme. Throws unless they differ only in the theme switch. Returns what
 *  puts both switches, each marked with its theme (data-theme-only), in a drawing of that page in the light theme. */
export function themeSwitches(light: string, dark: string, path: string): (html: string) => string {
  const forLight = SWITCH.exec(light)?.[0], forDark = SWITCH.exec(dark)?.[0]
  if (!forLight || !forDark || light.replace(forLight, '') !== dark.replace(forDark, '')) throw new Error(`${path} isn't drawn the same in both themes but for its theme switch.`)
  const both = forLight.replace('<button ', '<button data-theme-only="light" ') + forDark.replace('<button ', '<button data-theme-only="dark" ')
  return html => {
    if (!html.includes(forLight)) throw new Error(`${path} has no theme switch to draw for both themes.`)
    return html.replace(forLight, () => both)
  }
}

/** A painted page shows the theme switch for the theme public/theme.js chose; with no script, the light one. */
export const THEME_SWITCH_CSS = 'html:not([data-theme=dark]) #page-shell [data-theme-only=dark],html[data-theme=dark] #page-shell [data-theme-only=light]{display:none}'
