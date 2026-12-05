import { useCallback, useEffect, useRef, useState } from 'react'
import { matches, SHELL_COMPACT } from './media'
import { readStorage, writeStorage } from './storage'

// The fitted page size of each list is remembered, so the next session can warm that exact first page. A phone or tablet
// (the document scrolls, nothing to fit) uses a fixed page and remembers it apart from the desktop's.
const sizeKey = (scope: string) => `nightmail.page-size.${scope}${matches(SHELL_COMPACT) ? '.compact' : ''}`
const COMPACT_PAGE = 25
export function rememberedPageSize(scope: string) {
  const size = Number(readStorage(sizeKey(scope)))
  return Number.isInteger(size) && size > 0 ? size : null
}
// Unremembered, warming skips this list.
const rememberPageSize = (scope: string, size: number) => writeStorage(sizeKey(scope), String(size))

export function useAdaptivePageSize(minimum = 5, maximum = 20, scope?: string, onFirstFit?: (size: number) => void) {
  // The remembered size makes the first render ask for the page that was warmed (or cached) for it.
  const [pageSize, setPageSize] = useState(() => matches(SHELL_COMPACT) ? Math.max(minimum, Math.min(maximum, COMPACT_PAGE)) : (scope && rememberedPageSize(scope)) || minimum)
  const [measured, setMeasured] = useState(false)
  const fitted = useRef(false)
  // The node is in its final container when the ref attaches. A first-page read can use
  // its actual size now, before another render builds all of that page's placeholders.
  const tableRef = useCallback((table: HTMLDivElement | null) => {
    if (!table) return
    const surface = table.closest<HTMLElement>('.page-surface')
    if (!surface) { setMeasured(true); return }
    const measure = () => {
      let rows = COMPACT_PAGE
      if (!matches(SHELL_COMPACT)) {
        const style = getComputedStyle(surface)
        const tableStyle = getComputedStyle(table)
        const rowHeight = parseFloat(tableStyle.getPropertyValue('--table-row-height')) || parseFloat(style.getPropertyValue('--row-height')) || 38
        const footerHeight = parseFloat(style.getPropertyValue('--row-height-lg')) || 64
        const contentBottom = surface.getBoundingClientRect().bottom - parseFloat(style.paddingBottom)
        const availableBody = contentBottom - table.getBoundingClientRect().top - 36 - footerHeight
        rows = Math.floor(availableBody / rowHeight)
      }
      const size = Math.max(minimum, Math.min(maximum, rows))
      if (!fitted.current) { fitted.current = true; onFirstFit?.(size) }
      setPageSize(size)
      setMeasured(true)
      if (scope) rememberPageSize(scope, size)
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(surface)
    window.addEventListener('resize', measure)
    return () => { observer.disconnect(); window.removeEventListener('resize', measure) }
  }, [maximum, minimum, scope, onFirstFit])

  // Gate list queries on `measured` so mount requests the fitted page size once.
  return { pageSize, tableRef, measured }
}

export function useCursorPagination() {
  const [page, setPage] = useState(1)
  const [cursors, setCursors] = useState<(string | undefined)[]>([undefined])

  function onPageChange(nextPage: number, nextCursor?: string | null) {
    if (nextPage === page + 1 && nextCursor) {
      setCursors(current => {
        const next = [...current]
        next[nextPage - 1] = nextCursor
        return next
      })
      setPage(nextPage)
    } else if (nextPage >= 1 && nextPage <= cursors.length) {
      setPage(nextPage)
    }
  }

  function reset() {
    setPage(1)
    setCursors([undefined])
  }

  function cursorForPage(nextPage: number, nextCursor?: string | null) {
    return nextPage === page + 1 ? nextCursor ?? undefined : cursors[nextPage - 1]
  }

  return { page, cursor: cursors[page - 1], cursorForPage, onPageChange, reset }
}

/** `value` once it has stopped changing for `ms`: a search box's text, so a typed word is one request, not one per key. */
export function useDebounced<T>(value: T, ms = 250) {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => { const timer = window.setTimeout(() => setDebounced(value), ms); return () => window.clearTimeout(timer) }, [value, ms])
  return debounced
}

/** A list's search box over a search kept in the URL: the box holds its own text while you type and `write`s it once
 * you pause, so typing neither fetches per key nor races the previous navigation. A search changed elsewhere (Back,
 * Clear filters) replaces the text. The pause calls the newest `write`, not the one from the keystroke's render: that
 * one holds the URL as it was then (react-router hands a functional update the render's params), so a filter picked
 * while the search waited would be undone. */
export function useSearchDraft(search: string, write: (value: string) => void, ms = 250) {
  const [draft, setDraft] = useState(search)
  const written = useRef(search), typing = useRef<number | undefined>(undefined), latest = useRef(write)
  latest.current = write
  useEffect(() => { if (search !== written.current) { window.clearTimeout(typing.current); written.current = search; setDraft(search) } }, [search])
  useEffect(() => () => window.clearTimeout(typing.current), [])
  const type = (value: string) => { setDraft(value); window.clearTimeout(typing.current); typing.current = window.setTimeout(() => { written.current = value; latest.current(value) }, ms) }
  return [draft, type] as const
}
