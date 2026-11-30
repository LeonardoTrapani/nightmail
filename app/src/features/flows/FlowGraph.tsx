import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { ChevronRight, CircleCheck, CircleHelp, Hourglass, Mail, TriangleAlert, Zap } from 'lucide-react'
import { Icon } from '../../components/ui'
import { useMediaQuery } from '../../lib/media'
import { graphItems, layoutGraph, type GraphEnd, type GraphItem, type Layout, type Placed, type Size } from './graph'

// A flow drawn as a flowchart on one vertical axis: the trigger (a rounded start), each email (a box of one width), each
// wait (a small box), a condition before an email a tag skips (a diamond asking "Tagged upgraded?": yes goes round the
// email down the lane on the right and joins the axis below it, no goes through it), and the end (a small terminal).
// Read-only: an email opens as recipients get it; nothing drags.
//
// How it is laid out: every item is an HTML list item (the order a person meets them, for keyboard and screen readers),
// measured where it renders, then placed by layoutGraph (pure: sizes and width in, a position per item out) with a
// transform. Placing by transform means a node that moves when a step is inserted above it glides there (its layout box
// never moves, so nothing shifts), and the edges, one decorative SVG, are drawn from the same positions in the same
// commit: never an edge to a node that isn't placed. One column today; a second would set x per item, not a rewrite.

export type GraphKind = 'trigger' | 'send' | 'wait' | 'exit' | 'unknown'
export type GraphNodeView = {
  /** The step's name (none for the trigger). */
  name: string; kind: GraphKind
  /** The node's main line, and the same in words for its accessible name. */
  title: ReactNode; label: string
  /** Quiet lines under the title (a topic's reach) and what the step did, each in its parts; and what needs fixing. */
  lines?: string[][]; counts?: string[]; issues?: string[]
  /** The tag that skips this email: a condition before it, and a bypass. */
  skip?: string
  onOpen?: () => void
  /** What marks the node as changed when it differs from the last drawing: its definition, never its counts. */
  signature?: string
}
type Item = GraphItem<GraphNodeView>
const kindWords: Record<GraphKind, string> = { trigger: 'Starts', send: 'Email', wait: 'Wait', exit: 'End', unknown: 'Step' }
const kindIcon = { trigger: Zap, send: Mail, wait: Hourglass, exit: CircleCheck, unknown: CircleHelp } as const
// First drawing: nothing is marked. Same revision again (a poll that found nothing new): same signatures, nothing marked.
const signature = (node: GraphNodeView) => node.signature ?? JSON.stringify([node.kind, node.label, node.lines ?? [], node.issues ?? [], node.skip ?? ''])
const spoken = (node: GraphNodeView) => [`${kindWords[node.kind]}: ${node.label}`, ...(node.lines ?? []).map(line => line.join(', ')), node.counts?.join(', '), ...(node.issues ?? []).map(issue => issue.replace(/\.$/, ''))].filter(Boolean).join('. ') + '.'
/** Parts with a dot between them; where the line breaks, the dot before the part that moves down is gone. */
function Dotted({ parts }: { parts: string[] }) {
  return <span className="flow-gnode__line flow-dotted"><span>{parts.map((part, i) => <span key={i}>{part}</span>)}</span></span>
}

// ---------------------------------------------------------------- the graph
export function FlowGraph({ nodes, end, detached = [], label }: { nodes: GraphNodeView[]; end: GraphEnd; detached?: GraphNodeView[]; label: string }) {
  const items: Item[] = graphItems(nodes, detached)
  // Said at an open end: in the drawing beside its mark, and to a screen reader where the path ends.
  const ending = end.kind === 'empty' ? 'No steps yet' : end.kind === 'loop' ? backWords(end.to, nodes) : undefined

  const root = useRef<HTMLDivElement>(null), still = useMediaQuery('(prefers-reduced-motion: reduce)'), narrow = useMediaQuery('(max-width: 640px)')
  const [layout, setLayout] = useState<Layout | null>(null)
  // A new layout under a drawn graph: how far into moving there from where things were.
  const [motion, setMotion] = useState<{ from: Layout; ms: number } | null>(null)
  const layoutRef = useRef<Layout | null>(null), shownRef = useRef<Layout | null>(null)
  const measure = () => {
    const el = root.current
    if (!el) return
    // The lane's width is a token (flows.css); a node's is what an email's box measures (one width for all of them).
    const lane = parseFloat(getComputedStyle(el).getPropertyValue('--flow-lane')) || 40, sizes = new Map<string, Size>()
    let node = 0
    for (const li of el.querySelectorAll<HTMLElement>('[data-graph-item]')) { sizes.set(li.dataset.graphItem!, { width: li.offsetWidth, height: li.offsetHeight }); if (li.matches('.flow-gnode--send, .flow-gnode--condition')) node = Math.max(node, li.offsetWidth) }
    node ||= Math.min(320, el.clientWidth)
    const next = layoutGraph(items, sizes, el.clientWidth, { narrow, lane, node, openEnd: end.kind !== 'done' })
    const current = layoutRef.current
    if (current && JSON.stringify(current) === JSON.stringify(next)) return
    layoutRef.current = next
    setLayout(next)
    // A layout that changed under a drawn graph is eased into, unless motion is reduced or the width changed.
    // It starts from where things are now, so a save that lands during a glide bends it instead of jumping.
    if (current && !still && current.width === next.width) setMotion({ from: shownRef.current ?? current, ms: 0 })
  }
  useLayoutEffect(measure)
  useEffect(() => {
    const el = root.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(() => measure())
    observer.observe(el)
    for (const li of el.querySelectorAll('[data-graph-item]')) observer.observe(li)
    return () => observer.disconnect()
  })
  useEffect(() => {
    if (!motion || motion.ms >= MOTION_MS) return
    let frame = 0
    const start = performance.now()
    const step = (now: number) => { const ms = Math.min(MOTION_MS, Math.max(0, now - start)); setMotion(m => m && { ...m, ms }); if (ms < MOTION_MS) frame = requestAnimationFrame(step) }
    frame = requestAnimationFrame(step)
    return () => cancelAnimationFrame(frame)
  }, [motion?.from]) // eslint-disable-line react-hooks/exhaustive-deps

  // What changed since the last drawing: a new node fades in where it will sit, a changed one is marked for a moment.
  const seen = useRef<Map<string, string> | null>(null), [flash, setFlash] = useState<{ added: Set<string>; changed: Set<string> }>({ added: new Set(), changed: new Set() })
  const drawn = items.map(item => [item.key, item.kind === 'node' ? signature(item.node) : item.kind] as const), shape = JSON.stringify(drawn)
  useLayoutEffect(() => {
    const before = seen.current, now = new Map<string, string>(drawn)
    seen.current = now
    if (!before) return
    const added = new Set([...now.keys()].filter(key => !before.has(key))), changed = new Set([...now].filter(([key, sig]) => before.has(key) && before.get(key) !== sig).map(([key]) => key))
    if (!added.size && !changed.size) { setFlash(current => current.added.size || current.changed.size ? { added: new Set(), changed: new Set() } : current); return }
    setFlash({ added, changed })
    const timer = window.setTimeout(() => setFlash({ added: new Set(), changed: new Set() }), 1400)
    return () => window.clearTimeout(timer)
  }, [shape]) // eslint-disable-line react-hooks/exhaustive-deps

  // Arrow keys move through the nodes in order, as Tab does; Enter opens one that opens.
  function onKeyDown(event: KeyboardEvent<HTMLElement>) {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
    const boxes = [...(root.current?.querySelectorAll<HTMLElement>('[data-graph-box]') ?? [])], index = boxes.indexOf(document.activeElement as HTMLElement)
    const to = index < 0 ? undefined : boxes[index + (event.key === 'ArrowDown' ? 1 : -1)]
    if (to) { event.preventDefault(); to.focus() }
  }

  // Only a new layout at the same width glides: a resize places everything at once.
  const gliding = Boolean(motion && motion.ms < MOTION_MS)
  // Nodes and edges are drawn from this one layout, in one commit, so they can't part while they move.
  const shown = layout && motion && gliding ? blend(motion.from, layout, ease(Math.min(1, motion.ms / GLIDE_MS))) : layout
  useLayoutEffect(() => { shownRef.current = shown })
  // What is new and how far it has faded in, on the glide's own clock: its nodes and its edges.
  const fresh = motion && gliding ? { keys: flash.added, opacity: ease(Math.max(0, Math.min(1, (motion.ms - FADE_AT_MS) / (MOTION_MS - FADE_AT_MS)))) } : null
  const render = (item: Item) => {
    const spot = shown?.at[item.key]
    const style = spot ? { transform: `translate(${spot.x}px, ${spot.y}px)`, ...fresh?.keys.has(item.key) ? { opacity: fresh.opacity } : {} } : { visibility: 'hidden' as const }
    const className = ['flow-gnode', `flow-gnode--${item.kind === 'node' ? item.node.kind : item.kind}`, item.kind === 'node' && item.node.issues?.length ? 'flow-gnode--wide' : ''].filter(Boolean).join(' ')
    if (item.kind === 'title') return <li key={item.key} data-graph-item={item.key} className={className} style={style}>{item.text}</li>
    if (item.kind === 'condition') return <li key={item.key} data-graph-item={item.key} className={className} style={style}>
      <div className="flow-gnode__condition" data-graph-box={item.key} tabIndex={0}><span className="sr-only">Condition: tagged {item.tag}. Yes skips the next email.</span><span aria-hidden="true">Tagged {item.tag}?</span></div>
    </li>
    const node = item.node
    const body = <>
      <span className="flow-gnode__icon"><Icon icon={kindIcon[node.kind]} size="sm" tone="muted" /></span>
      <span className="flow-gnode__main">
        <span className="sr-only">{kindWords[node.kind]}: </span>
        <span className="flow-gnode__title">{node.title}</span>
        {node.lines?.map((line, i) => <Dotted key={i} parts={line} />)}
        {node.counts && <Dotted parts={node.counts} />}
        {node.issues?.map((issue, i) => <span key={i} className="flow-gnode__issue"><Icon icon={TriangleAlert} size="xs" />{issue}</span>)}
      </span>
      {node.onOpen && <span className="flow-gnode__icon flow-gnode__chevron"><Icon icon={ChevronRight} size="sm" tone="faint" /></span>}
    </>
    const box = ['flow-gnode__box', flash.changed.has(item.key) && 'flow-gnode__box--changed'].filter(Boolean).join(' ')
    return <li key={item.key} data-graph-item={item.key} className={className} style={style}>
      {node.onOpen ? <button type="button" className={box} data-graph-box={item.key} aria-label={spoken(node)} onClick={node.onOpen}>{body}</button>
        : <div className={box} data-graph-box={item.key} tabIndex={0}>{body}</div>}
    </li>
  }

  const loose = items.findIndex(item => item.kind === 'title'), reached = loose < 0 ? items : items.slice(0, loose)
  return <div ref={root} className="flow-graph" style={{ height: layout?.height ?? 0 }}>
    {shown && <Edges layout={shown} items={items} end={end} fresh={fresh} words={ending} />}
    <ol className="flow-graph__items" aria-label={label} onKeyDown={onKeyDown}>
      {reached.map(render)}
      {ending && <li key="end" className="sr-only">{ending}</li>}
      {items.slice(reached.length).map(render)}
    </ol>
  </div>
}
/** Nodes glide first, then what is new fades in, so nothing passes over a node appearing. */
const GLIDE_MS = 180, FADE_AT_MS = 120, MOTION_MS = 300
/** Where a loop leads, by kind and place: "Back to the first email". */
const ORDINALS = ['first', 'second', 'third', 'fourth', 'fifth', 'sixth', 'seventh', 'eighth']
function backWords(to: string, nodes: GraphNodeView[]) {
  const target = nodes.find(node => node.kind !== 'trigger' && node.name === to), kind = target?.kind === 'send' ? 'email' : target?.kind === 'wait' ? 'wait' : undefined
  const place = ORDINALS[nodes.filter(node => node.kind === target?.kind).findIndex(node => node === target)]
  return kind && place ? `Back to the ${place} ${kind}` : 'Back to an earlier step'
}
const ease = (t: number) => 1 - (1 - t) ** 3
/** Positions part way from one layout to the next; an item new to the next stays where it will sit. */
function blend(from: Layout, to: Layout, t: number): Layout {
  const at: Record<string, Placed> = Object.create(null)
  for (const [key, b] of Object.entries(to.at)) { const a = from.at[key]; at[key] = a ? { x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t, width: b.width, height: a.height + (b.height - a.height) * t } : b }
  return { ...to, at }
}

// ---------------------------------------------------------------- the edges
const R = 8
/** The edges: one per pair of items on the path with one arrowhead into the lower (none into a condition's diamond); at a
 *  condition, "no" straight down into the email and "yes" right and down the lane (its head midway), back into the axis
 *  below the email from the side with no head there; an open end is a short edge to a hollow mark.
 *  Decorative: the list says it all. Edges to a node that has just appeared fade in with it. */
function Edges({ layout, items, end, fresh, words }: { layout: Layout; items: Item[]; end: GraphEnd; fresh: { keys: Set<string>; opacity: number } | null; words?: string }) {
  const { axis, lane, at } = layout, path = items.filter(item => item.kind === 'condition' || (item.kind === 'node' && item.inPath)).filter(item => at[item.key])
  const solid: string[] = [], faded: string[] = [], labels: { x: number; y: number; text: string; fresh: boolean }[] = [], diamonds: { cy: number; fresh: boolean }[] = []
  const isFresh = (...keys: string[]) => Boolean(fresh && keys.some(key => fresh.keys.has(key)))
  const top = (item: Item) => item.kind === 'condition' ? at[item.key]!.y + at[item.key]!.height / 2 - R : at[item.key]!.y
  const bottom = (item: Item) => item.kind === 'condition' ? at[item.key]!.y + at[item.key]!.height / 2 + R : at[item.key]!.y + at[item.key]!.height
  const head = (y: number) => `M ${axis - 4} ${y - 6} L ${axis} ${y} L ${axis + 4} ${y - 6}`
  path.forEach((item, i) => {
    if (i === 0) return
    // A condition is a point on the path, not a destination: its connector runs into the diamond without a head.
    const prev = path[i - 1]!, y0 = bottom(prev), y1 = item.kind === 'condition' ? top(item) : top(item) - 1, into = isFresh(prev.key, item.key) ? faded : solid
    into.push(`M ${axis} ${y0} L ${axis} ${y1}`, ...item.kind === 'condition' ? [] : [head(y1)])
    if (prev.kind === 'condition') labels.push({ x: axis + 8, y: (y0 + y1) / 2 + 4, text: 'no', fresh: into === faded })
  })
  // Between two nodes that were there before, with new ones appearing between them, the connector stays as one line while
  // the lower one glides; the new connectors are parts of that line, so nothing breaks or pops.
  if (fresh) {
    let before: Item | undefined
    path.forEach((item, i) => {
      if (fresh.keys.has(item.key)) return
      if (before && before !== path[i - 1]) solid.push(`M ${axis} ${bottom(before)} L ${axis} ${top(item) - (item.kind === 'condition' ? 0 : 1)}`, ...item.kind === 'condition' ? [] : [head(top(item) - 1)])
      before = item
    })
  }
  const last = path.at(-1), stub = last && end.kind !== 'done' ? { from: bottom(last), to: bottom(last) + 24 } : null
  if (stub) (isFresh(last!.key) ? faded : solid).push(`M ${axis} ${stub.from} L ${axis} ${stub.to}`)
  path.forEach((item, i) => {
    if (item.kind !== 'condition') return
    const email = path[i + 1], after = path[i + 2], p = at[item.key]!, cy = p.y + p.height / 2
    if (!email) return
    const below = bottom(email), join = after ? (below + top(after)) / 2 : stub ? below + 12 : below + 16, into = isFresh(item.key, email.key) ? faded : solid
    diamonds.push({ cy, fresh: into === faded })
    into.push(`M ${axis + R} ${cy} H ${lane - R} Q ${lane} ${cy} ${lane} ${cy + R} V ${join - R} Q ${lane} ${join} ${lane - R} ${join} H ${axis}`)
    const mid = Math.round((cy + join) / 2)
    into.push(`M ${lane - 4} ${mid - 3} L ${lane} ${mid + 3} L ${lane + 4} ${mid - 3}`)
    labels.push({ x: axis + R + 6, y: cy - 6, text: 'yes', fresh: into === faded })
  })
  const stroke = { fill: 'none', stroke: 'currentColor', strokeWidth: 1.5, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const }
  const diamond = (cy: number) => `M ${axis} ${cy - R} L ${axis + R} ${cy} L ${axis} ${cy + R} L ${axis - R} ${cy} Z`
  return <svg className="flow-graph__edges" width={layout.width} height={layout.height} aria-hidden="true" focusable="false">
    <path d={solid.join(' ')} {...stroke} />
    {faded.length > 0 && <path d={faded.join(' ')} {...stroke} opacity={fresh?.opacity ?? 1} />}
    {diamonds.map((d, i) => <path key={i} className="flow-graph__diamond" d={diamond(d.cy)} strokeWidth={1.5} stroke="currentColor" opacity={d.fresh ? fresh?.opacity ?? 1 : 1} />)}
    {labels.map((l, i) => <text key={i} className="flow-graph__label" x={l.x} y={l.y} opacity={l.fresh ? fresh?.opacity ?? 1 : 1}>{l.text}</text>)}
    {stub && <circle cx={axis} cy={stub.to + 4} r={4} {...stroke} />}
    {stub && words && <text className="flow-graph__label" x={axis + 12} y={stub.to + 8}>{words}</text>}
  </svg>
}
/** A subject as written: its {{placeholders}} quieter, in mono; the words around them as they are. */
export function WrittenSubject({ text }: { text: string }) {
  return <>{text.split(/(\{\{[^{}]*\}\})/).map((part, i) => i % 2 ? <span key={i} className="flow-gnode__code">{part}</span> : part)}</>
}
