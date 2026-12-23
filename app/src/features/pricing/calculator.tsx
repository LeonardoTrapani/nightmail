import { useEffect, useState, type CSSProperties, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { productName } from '../../../../api/src/brand'
import { COMPARISONS, OFFERS, PRESETS } from './compare'
import { PRICING_VENDORS } from './docs/registry'
import { GROUPS } from './page/comparison'
import { Caption, Checked, SITE_LINKS, TRADEMARKS, Way, type Start } from './page/page'
import { billMath, count, formatCount, money, nightmail, nightmailBill, ucOf, vendorRows, yearlyFloor, type Offer, type Usage } from './prices'

// The price calculator (/pricing), a price page like the comparisons (page/page.tsx, whose frame, type and table this
// uses: page/page.css): the site's bar, then the answer as the verdict, Nightmail's monthly bill at the reader's numbers,
// with the rate and the free allowance under it and the way in. Then the numbers themselves (emails sent and received a
// month, contacts) with the three sizes that set them, and the table they price: Nightmail's row, then a row for each
// other service with a price read at those numbers (compare/index.ts, OFFERS), cheapest first, each with its plan, its
// price and a bar on one scale, and a link to its comparison; how the bill adds up; the terms; and every comparison. The numbers are in
// the address (/pricing?sent=…&received=…&contacts=…; &teammates=… too, for the services that charge by the seat), so a
// link opens the calculator on them. Every Nightmail figure carries the usage it prices (Ours), which the pre-merge
// check reads back. Nothing here imports a stylesheet or needs a browser, so that check and the build
// (page/prerender.tsx) can render it.

const FIELDS = [
  { key: 'sent', label: 'Sent a month', name: 'Emails sent a month' },
  { key: 'received', label: 'Received a month', name: 'Emails received a month' },
  { key: 'contacts', label: 'Contacts', name: 'Contacts' },
] as const
type Field = (typeof FIELDS)[number]['key']
type Values = Record<Field, string>
const DEFAULT = PRESETS[0]!.usage
/** The heading keeps at least this many characters' room (its type is sized by its longest line: page.css), so the
 *  usual bills don't resize it; a longer one steps it down. */
const HEADING_ROOM = 22

/** A Nightmail figure, marked with the usage it prices (api/scripts/check-premerge.ts reads it back). */
function Ours({ sent, received, children }: { sent: number; received: number; children: string }) {
  return <span data-nightmail-sent={sent} data-nightmail-received={received}>{children}</span>
}
/** A service's comparison: its own, or for a second offer of a vendor's (Resend's marketing plans) the vendor's. */
const comparisonPath = (offer: Offer) => (COMPARISONS.find(c => c.offer === offer) ?? COMPARISONS.find(c => c.offer.vendor === offer.vendor))!.path
/** Vendors with more than one offer in the table (Resend / Resend marketing) show each offer's own name. */
const multiOfferVendors = new Set(OFFERS.filter((offer, _, all) => all.some(other => other !== offer && other.vendor === offer.vendor)).map(offer => offer.vendor))
const offerLabel = (offer: Offer) => multiOfferVendors.has(offer.vendor) ? offer.name : offer.vendor
/** A price's bar: its share of the dearest price in the table. */
const Meter = ({ share }: { share: number }) => <td className="pc-meter" aria-hidden="true"><span data-none={share === 0 ? '' : undefined} style={{ '--share': share } as CSSProperties} /></td>

/** The calculator, on the numbers in the address. start: the way in (page/view.tsx, page/prerender.tsx); header: the
 *  site's bar. */
export function PricingCalculator({ start, header }: { start?: Start; header?: ReactNode }) {
  const [params, setParams] = useSearchParams()
  const [values, setValues] = useState<Values>(() => Object.fromEntries(FIELDS.map(({ key }) => [key, formatCount(params.has(key) ? count(params.get(key)) : DEFAULT[key])])) as Values)
  const u: Usage = { sent: count(values.sent), received: count(values.received), contacts: count(values.contacts), seats: params.has('teammates') ? count(params.get('teammates')) : DEFAULT.seats }
  const preset = PRESETS.find(p => FIELDS.every(({ key }) => p.usage[key] === u[key]) && p.usage.seats === u.seats)
  // What the reader types is in the address at once, so the page can be linked as it stands. A size sets its own
  // teammates; typing keeps the address's.
  const change = (next: Values, seats = params.get('teammates')) => {
    setValues(next)
    setParams(new URLSearchParams([...FIELDS.map(({ key }) => [key, String(count(next[key]))]), ...seats === null ? [] : [['teammates', String(count(seats))]]]), { replace: true, preventScrollReset: true })
  }
  const bill = nightmailBill(u.sent, u.received), floor = yearlyFloor(bill.uc), rows = vendorRows(OFFERS, u).sort((a, b) => a.cents - b.cents)
  const top = [bill.uc, ...rows.map(row => ucOf(row.cents))].reduce((a, b) => b > a ? b : a, 0n)
  const share = (uc: bigint) => top === 0n ? 0 : Number(uc) / Number(top)
  const emails = u.sent + u.received, lines = [`${productName} ${bill.text} a month.`, `For ${formatCount(emails)} ${emails === 1 ? 'email' : 'emails'}.`]
  // What a screen reader hears, once the reader stops typing for a moment.
  const shownPaths = new Set(rows.map(row => comparisonPath(row.offer)))
  const moreGroups = GROUPS.map(group => ({ ...group, items: COMPARISONS.filter(c => c.focus === group.focus && !shownPaths.has(c.path)) })).filter(group => group.items.length > 0)
  const summary = `${formatCount(u.sent)} emails sent and ${formatCount(u.received)} received a month, ${formatCount(u.contacts)} contacts: ${productName} ${bill.text} a month${rows.map(row => `; ${offerLabel(row.offer)} ${row.plan} ${money(row.cents)}`).join('')}.`
  const [said, setSaid] = useState(summary)
  useEffect(() => { const timer = setTimeout(() => setSaid(summary), 700); return () => clearTimeout(timer) }, [summary])
  return <div className="pp pc">
    {header}
    <main className="pp-col">
      <section className="pp-hero" aria-labelledby="pp-h1">
        <h1 id="pp-h1" className="pp-verdict" style={{ '--chars': Math.max(HEADING_ROOM, ...lines.map(line => line.length)) } as CSSProperties}>
          <span className="pp-line" data-lead="">{productName} <Ours sent={u.sent} received={u.received}>{bill.text}</Ours> a month.</span>
          <span className="pp-line"> {lines[1]}</span>
        </h1>
        <p className="pp-caption"><Caption text={[`${nightmail.perThousand} per 1,000 emails · ${formatCount(nightmail.freeSent)} sent and ${formatCount(nightmail.freeReceived)} received free every month`]} /></p>
        <Way start={start} />
      </section>

      <section id="month" className="pp-section" aria-labelledby="month-title">
        <h2 id="month-title" className="sr-only">A month at your numbers</h2>
        <div className="pc-bar" role="group" aria-label="Your numbers">
          {FIELDS.map(({ key, label, name }) => <label key={key} className="pc-field">
            <span className="pc-label">{label}</span>
            <input className="pc-input" name={key} aria-label={name} inputMode="numeric" autoComplete="off" spellCheck={false} maxLength={14} value={values[key]}
              onChange={event => change({ ...values, [key]: event.target.value })}
              onBlur={() => { const tidy = formatCount(count(values[key])); if (tidy !== values[key]) setValues({ ...values, [key]: tidy }) }} />
          </label>)}
          <div className="pc-presets" role="group" aria-label="Sizes">
            {PRESETS.map(p => <button key={p.name} type="button" className="pc-preset" aria-pressed={preset === p}
              onClick={() => change(Object.fromEntries(FIELDS.map(({ key }) => [key, formatCount(p.usage[key])])) as Values, null)}>{p.name}</button>)}
          </div>
        </div>
        <p className="sr-only" aria-live="polite">{said}</p>
        <table className="pp-table pc-table">
          <thead><tr><th scope="col">Service</th><th scope="col" data-last="">Plan</th><th className="pc-meter" aria-hidden="true" /><th scope="col" data-align="end">A month</th></tr></thead>
          <tbody>
            <tr data-mark="">
              <th scope="row">{productName}</th>
              <td data-last="">No plan</td>
              <Meter share={share(bill.uc)} />
              <td data-align="end"><Ours sent={u.sent} received={u.received}>{bill.text}</Ours></td>
            </tr>
            {rows.map(row => <tr key={row.offer.id} data-offer={row.offer.id}>
              <th scope="row"><Link to={comparisonPath(row.offer)}>{offerLabel(row.offer)}</Link></th>
              <td data-last="">{row.plan}</td>
              <Meter share={share(ucOf(row.cents))} />
              <td data-align="end">{money(row.cents)}</td>
            </tr>)}
          </tbody>
        </table>
        {/* What makes the figures honest, closed, as under a comparison's table. */}
        <details className="pp-qa pp-method"><summary><span className="pp-qa-q">How we compared</span></summary>
          <p>Each service’s cheapest plan that holds these numbers and {formatCount(u.seats)} {u.seats === 1 ? 'teammate' : 'teammates'}, or pay-as-you-go where that costs less: list prices before tax, monthly billing, no promotions. A service with no price read at these numbers isn’t listed.</p>
          {rows.length > 0 && <Checked sources={rows.map(row => ({ url: row.offer.pricing, checked: row.offer.checked }))} />}
          <p>{TRADEMARKS}</p>
        </details>
      </section>

      <section id="bill" className="pp-section" aria-labelledby="bill-title">
        <h2 id="bill-title" className="pp-h2">The bill</h2>
        <dl className="pc-math">
          <div><dt>Sent</dt><dd>{billMath(bill.sent)}</dd><dd><Ours sent={u.sent} received={0}>{bill.sent.text}</Ours></dd></div>
          <div><dt>Received</dt><dd>{billMath(bill.received)}</dd><dd><Ours sent={0} received={u.received}>{bill.received.text}</Ours></dd></div>
          <div><dt>Contacts and teammates</dt><dd>No charge</dd><dd><Ours sent={0} received={0}>{nightmailBill(0, 0).text}</Ours></dd></div>
        </dl>
      </section>

      <section id="terms" className="pp-section" aria-labelledby="terms-title">
        <h2 id="terms-title" className="pp-h2">Terms</h2>
        <ul className="pp-list">
          <li>{nightmail.perThousand} per 1,000 emails, sent or received, after {formatCount(nightmail.freeSent)} sent and {formatCount(nightmail.freeReceived)} received free every month. Each recipient counts as one email.</li>
          <li>Paid from prepaid credit. Top-ups start at {nightmail.minTopUp} and expire {nightmail.expiresAfterMonths} months after purchase.{floor && ` At this size that’s at least ${floor} a year.`}</li>
          <li>Received mail kept past {nightmail.storageAfterDays} days: {nightmail.storagePerGb} per GB a month after {nightmail.freeStorageGb} GB free.</li>
        </ul>
      </section>

      <section id="comparisons" className="pp-section" aria-labelledby="comparisons-title">
        <h2 id="comparisons-title" className="pp-h2">More comparisons</h2>
        {moreGroups.map(group => <div key={group.id} className="pc-group">
          <h3>{group.title}</h3>
          <ul className="pc-links">{group.items.map(c => <li key={c.slug}><Link to={c.path}>{c.offer.vendor}</Link></li>)}</ul>
        </div>)}
        <div className="pc-group">
          <h3>Plans and prices</h3>
          <ul className="pc-links">{PRICING_VENDORS.map(slug => <li key={slug}><Link to={`/pricing/${slug}`}>{COMPARISONS.find(c => c.slug === slug)!.offer.vendor} pricing</Link></li>)}</ul>
        </div>
        <p className="pc-all"><Link to="/compare">All {COMPARISONS.length} comparisons</Link></p>
      </section>
    </main>
    <footer className="pp-end"><nav aria-label="More pages">
      {SITE_LINKS.filter(link => link.path !== '/pricing').map(link => <a key={link.path} href={link.path}>{link.title}</a>)}
    </nav></footer>
  </div>
}
