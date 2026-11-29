import { useEffect, useRef, type CSSProperties, type ReactNode } from 'react'
import { formatCount, nightmail } from '../../../pricing/prices.ts'
import { PANELS } from '../../../pricing/panels.ts'
import { MONTHS, OPENING, usd } from '../data'
import { OPEN } from '../said'
import send from './send.webp'
import receive from './receive.webp'
import agent from './agent.webp'
import campaign from './campaign.webp'
import price from './price.webp'
import open from './open.webp'
import bare from './bare.webp'
import './along.css'

// Along the table: what the rest of the product is, an object each, past the set on the same table (Ryan's pick of eight).
// Every photograph has the set's own camera (crt/SOURCES.md), so the table's edge runs on from one to the next, and each
// is shown at the set's scale. In a wide window (along.css, the pan) scrolling moves the room sideways, one pixel for
// one: the page scrolls as any page does and the room follows it, so a wheel, a trackpad, a touch, the keyboard and the
// scrollbar all work as they do anywhere, in both directions, and past the last object the page scrolls on to its end.
// The words for the object in the middle stand still under the table and change with it. In a narrow window, a short
// one, or with reduced motion, the same objects stand one under another.

// What is said of each: the product's panels (pricing/panels.ts), the price from the billing code, and the license. k: how
// far it stands from the first, in the set's height; half: half its width, the same; c: where its middle is across its
// photograph; tall: how much of the photograph's height it needs.
type Thing = { id: string; src: string; name: string; line: string; href?: string; k: number; half: number; c?: number; tall: number }
const said = (id: 'send' | 'receive' | 'agent' | 'campaign') => ({ name: PANELS[id].title.replace(/\.$/, ''), line: PANELS[id].line })
const THINGS: Thing[] = [
  { id: 'send', src: send, ...said('send'), href: '/docs/api/sendEmail', k: 0, half: .5, tall: 480 },
  { id: 'receive', src: receive, ...said('receive'), href: '/docs/receiving', k: 1.2, half: .42, tall: 450 },
  { id: 'agent', src: agent, ...said('agent'), href: '/docs/mcp', k: 2.2, half: .28, tall: 800 },
  { id: 'campaign', src: campaign, ...said('campaign'), k: 3.15, half: .37, tall: 670 },
  { id: 'price', src: price, name: `${nightmail.perThousand} per 1,000 emails`, line: `${formatCount(nightmail.freeSent)} sent and ${formatCount(nightmail.freeReceived)} received free every month.`, href: '/pricing', k: 4.2, half: .39, tall: 840 },
  { id: 'open', src: open, ...OPEN, k: 5.62, half: .75, c: .567, tall: 755 },
]
/** Where the way in lies again, past the last object. */
const END = 7
const ours = MONTHS[OPENING].find(line => line.ours)!
const Photo = ({ src }: { src: string }) => <img src={src} alt="" width={1440} height={860} loading="lazy" decoding="async" draggable={false} />

export function Along({ way }: { way: ReactNode }) {
  const section = useRef<HTMLElement>(null), stage = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const root = document.documentElement, el = section.current!, room = stage.current!
    const pan = matchMedia('(min-width: 900px) and (min-height: 520px) and (prefers-reduced-motion: no-preference)')
    // Where the browser has scroll-driven animations along.css moves the room itself; elsewhere this does.
    const driven = CSS.supports('animation-timeline: scroll()') && CSS.supports('animation-range: 0px 1px')
    const moved = [el.parentElement!.querySelector<HTMLElement>('.chy-col')!, ...room.querySelectorAll<HTMLElement>('.chy-strip, .chy-again')]
    const things = [...room.querySelectorAll<HTMLElement>('.chy-thing')], words = [...room.querySelectorAll<HTMLElement>('.chy-said > li')], again = room.querySelector<HTMLElement>('.chy-again')!
    /** Where the page is scrolled to when each object is in the middle of the window, and when the label is. */
    const stops = () => things.map(thing => thing.offsetLeft + thing.offsetWidth * Number(thing.dataset.c) - room.clientWidth / 2)
    const far = () => again.offsetLeft - room.clientWidth / 2
    let frame = 0
    const draw = () => {
      frame = 0
      const to = pan.matches ? Math.min(Math.max(scrollY, 0), far()) : 0, at = far()
      // a swipe back along the table is not a swipe back a page (at either end of it, it is)
      root.style.overscrollBehaviorX = pan.matches && to > 0 && to < at ? 'none' : ''
      if (driven) return
      for (const part of moved) part.style.transform = pan.matches ? `translateX(${-to}px)` : ''
      const reach = room.querySelector<HTMLElement>('.chy-thing')!.offsetHeight / 860 * 736 * .46
      stops().forEach((stop, i) => words[i]!.toggleAttribute('data-on', pan.matches && Math.abs(stop - to) < reach))
    }
    const ask = () => { frame ||= requestAnimationFrame(draw) }
    // The room moves sideways, so a sideways swipe or wheel moves it too, as far as it was swept.
    const wheel = (event: WheelEvent) => {
      if (!pan.matches || event.ctrlKey || Math.abs(event.deltaX) <= Math.abs(event.deltaY)) return
      scrollBy({ top: event.deltaX * (event.deltaMode === 1 ? 40 : event.deltaMode === 2 ? innerWidth : 1), behavior: 'instant' })
    }
    // Left and right go from one object to the next.
    const key = (event: KeyboardEvent) => {
      if (!pan.matches || event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft')) return
      if ((event.target as Element | null)?.closest?.('input, textarea, select, [contenteditable], [role=menu], [role=dialog]')) return
      const all = [0, ...stops(), far()], to = event.key === 'ArrowRight' ? all.find(stop => stop > scrollY + 2) : all.filter(stop => stop < scrollY - 2).at(-1)
      if (to === undefined) return
      event.preventDefault()
      scrollTo({ top: to, behavior: 'smooth' })
    }
    // A control reached with the keyboard brings the room to where it is.
    const focus = (event: FocusEvent) => {
      const on = event.target as HTMLElement
      if (!pan.matches || !on.matches(':focus-visible')) return
      const word = words.findIndex(item => item.contains(on))
      if (word >= 0) scrollTo({ top: stops()[word]! })
      else if (again.contains(on)) scrollTo({ top: far() })
      else if (moved[0]!.contains(on)) scrollTo({ top: 0 })
    }
    draw()
    addEventListener('scroll', ask, { passive: true }); addEventListener('resize', ask); pan.addEventListener('change', ask)
    addEventListener('wheel', wheel, { passive: true }); addEventListener('keydown', key); document.addEventListener('focusin', focus)
    return () => {
      cancelAnimationFrame(frame); root.style.overscrollBehaviorX = ''
      removeEventListener('scroll', ask); removeEventListener('resize', ask); pan.removeEventListener('change', ask)
      removeEventListener('wheel', wheel); removeEventListener('keydown', key); document.removeEventListener('focusin', focus)
    }
  }, [])
  return <section className="chy-along" aria-label="What it does" ref={section} style={{ '--end': END } as CSSProperties}>
    <div className="chy-stage" ref={stage}>
      <div className="chy-strip">{THINGS.map((thing, i) => <div key={thing.id} className="chy-thing" data-c={thing.c ?? .5} style={{ '--n': i, '--k': thing.k, '--half': thing.half, '--c': thing.c ?? .5, '--tall': thing.tall } as CSSProperties}>
        <Photo src={thing.src} />
        {thing.id === 'price' && <p className="chy-paper" aria-hidden="true">{formatCount(OPENING)} emails <b>{usd(ours.dollars)}</b></p>}
      </div>)}</div>
      <ul className="chy-said" role="list">{THINGS.map((thing, i) => <li key={thing.id} style={{ '--n': i, '--k': thing.k } as CSSProperties}>
        <h2>{thing.href ? <a href={thing.href} {...thing.href.startsWith('http') ? { target: '_blank', rel: 'noopener' } : {}}>{thing.name}</a> : thing.name}</h2>
        <p>{thing.line}</p>
      </li>)}</ul>
      <div className="chy-again"><Photo src={bare} />{way}</div>
    </div>
  </section>
}
