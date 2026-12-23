// Single source of truth for when Logs shows the side facet rail: imported by features/logs/index.tsx
// and injected into public/theme.js by vite.config.ts so early boot fetches match the page's rail visibility.
export const LOGS_RAIL_QUERY = '(min-width: 1200px)'
