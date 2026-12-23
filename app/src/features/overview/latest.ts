// Latest emails shows the newest five, on every window: a glance at what just happened, with Logs one click away for
// the rest. A fixed count, so the route skeleton, the page's own skeleton and the loaded list are the same height.
export const LATEST_ROWS = 5

// The mail Latest emails is drawn from: the newest hundred (the API's largest page), whatever the window shows of
// them, so the failures among them can lead the list. The page and its warm-up (data/prefetch.ts) ask for the same.
// A stream scopes it to that stream's sent mail (received mail has no stream).
export const latestRequest = (regionId: string, stream: 'all' | 'transactional' | 'marketing' = 'all') =>
  stream === 'all' ? { regionId, direction: 'all' as const, page: 1, pageSize: 100 } : { regionId, direction: 'sent' as const, stream, page: 1, pageSize: 100 }
