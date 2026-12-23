import { cloneElement, Fragment, isValidElement, type HTMLAttributes, type ReactNode, type Ref } from 'react';
import { X, type LucideIcon } from 'lucide-react';
import { Link, useNavigate } from 'react-router';
import { CopyButton, IconButton, PageHeader, type Tone } from './primitives';
import { Icon } from './icon';
import { cx } from './cx';
import { useCompactShell } from '../../lib/media';

// The dashboard's page patterns, built from the primitives. Styles: "Page patterns" in styles/ui.css.

/** A list page, top to bottom: its header (PageHeader), optional tabs, one toolbar row (ListToolbar), the table or list
 *  (children) and its pagination. It fills the page's column, so the pagination sits at the bottom. */
export function ListPage({ header, tabs, toolbar, pagination, children, className }: { header: ReactNode; tabs?: ReactNode; toolbar?: ReactNode; pagination?: ReactNode; children: ReactNode; className?: string }) {
  return <div data-component="ListPage" className={cx('ui-list-page', className)}>{header}{tabs}{toolbar}{children}{pagination}</div>;
}

/** A card, the dashboard's one surface for a group of things on a page: a faint border and one step of fill, 16px inside.
 *  `settings`: a settings card, 20px inside, its SettingRow children parted by hairlines. */
export function Panel({ as: Tag = 'div', settings = false, className, children, ...rest }: { as?: 'div' | 'section' | 'article' | 'aside'; settings?: boolean; className?: string; children: ReactNode } & Omit<HTMLAttributes<HTMLElement>, 'className' | 'children'>) {
  return <Tag data-component="Panel" {...rest} className={cx('ui-panel', settings && 'ui-panel--settings', className)}>{children}</Tag>;
}

/** One setting in a settings Panel: what it is (a title over one muted line) on the left, its control on the right; on
 *  a phone the control drops under its label. */
export function SettingRow({ title, description, children, id, className }: { title: ReactNode; description?: ReactNode; children?: ReactNode; id?: string; className?: string }) {
  return <div data-component="SettingRow" id={id} className={cx('ui-setting-row', className)}>
    <div className="ui-setting-row__text"><div className="ui-setting-row__title">{title}</div>{description != null && <p className="ui-setting-row__description">{description}</p>}</div>
    {children != null && <div className="ui-setting-row__control">{children}</div>}
  </div>;
}

/** A page's main column with a rail beside it from 1280 px (352px, 56px from the column); under it below that. */
export function PageColumns({ rail, children, className }: { rail: ReactNode; children: ReactNode; className?: string }) {
  return <div data-component="PageColumns" className={cx('ui-page-columns', className)}><div className="ui-page-columns__main">{children}</div><aside className="ui-page-columns__rail">{rail}</aside></div>;
}

/** A list's one row of controls: the search fills the free width, then the filters (selects), then trailing utilities
 *  (`end`: an export or settings icon button). On a phone the search takes its own row. */
export function ListToolbar({ search, filters, end, className }: { search?: ReactNode; filters?: ReactNode; end?: ReactNode; className?: string }) {
  return <div data-component="ListToolbar" className={cx('ui-list-toolbar', className)}>
    {search && <div className="ui-list-toolbar__search">{search}</div>}
    {filters && <div className="ui-list-toolbar__filters">{filters}</div>}
    {end && <div className="ui-list-toolbar__end">{end}</div>}
  </div>;
}

/** A detail page's header: the kind of thing it is (`typeLabel`, sentence case: "Sent email") over its title, the back
 *  button, and its actions level with the title. `icon`: a quiet flat square before the title, neutral or in `tone`. */
export function DetailHeader({ typeLabel, title, backTo, actions, subtitle, icon, tone = 'neutral', className }: { typeLabel: ReactNode; title: ReactNode; backTo?: string; actions?: ReactNode; subtitle?: ReactNode; icon?: LucideIcon; tone?: Tone; className?: string }) {
  return <PageHeader className={cx('ui-detail-header', className)} eyebrow={typeLabel} title={title} backTo={backTo} actions={actions} subtitle={subtitle}
    leading={icon && <span className={cx('ui-detail-header__icon', `ui-tone--${tone}`)} aria-hidden="true"><Icon icon={icon} size="lg" /></span>} />;
}

/** One fact of a detail page: a muted label over its value; `mono` for IDs, DNS, endpoints and timestamps. */
export type Fact = { key?: string; label: ReactNode; value: ReactNode; mono?: boolean; title?: string };
/** The facts under a detail header, in one row on a desktop (two columns on a phone), each value on one line. */
export function FactsRow({ items, label, className }: { items: Fact[]; label?: string; className?: string }) {
  return <dl data-component="FactsRow" className={cx('ui-facts-row', className)} aria-label={label}>{items.map((item, index) => <div key={item.key ?? (typeof item.label === 'string' ? item.label : index)} className="ui-facts-row__item">
    <dt>{item.label}</dt><dd className={item.mono ? 'ui-facts-row__mono' : undefined} title={item.title}>{item.value}</dd>
  </div>)}</dl>;
}

/** An ID or key, mono and cut in the middle (its first `head` and last `tail` characters stay), with a copy button that
 *  shows on hover and focus (always on a touch screen). The whole value is in its title and read to a screen reader. */
export function Identifier({ value, head = 10, tail = 8, copyLabel = 'Copy ID', className }: { value: string; head?: number; tail?: number; copyLabel?: string; className?: string }) {
  const cut = value.length > head + tail + 1;
  return <span data-component="Identifier" className={cx('ui-identifier', className)}>
    <code className="ui-identifier__value" title={cut ? value : undefined}>{cut ? <><span aria-hidden="true">{value.slice(0, head)}…{value.slice(-tail)}</span><span className="sr-only">{value}</span></> : value}</code>
    <CopyButton value={value} label={copyLabel} />
  </span>;
}

/** A row of a page's side selector (SubNav): where it goes (`to`) or what choosing it does (`onSelect`, a filter), what
 *  it says, and whether it is the one shown. `text` is its label in the phone's picker when `label` isn't plain text;
 *  `lead` sits before it (an icon, a status dot) and `trail` after it (a lock); `count` is set at the row's end in
 *  tabular figures; `nested` sets it in under the row above (a kind of what that row lists). `id` names a row that has
 *  no `to` (a button): it is the row's key and its value in the phone's picker, so the same row in `groups` and in
 *  `pickerGroups` is one identity. A link is the page shown (aria-current); a button is a toggle and always says
 *  whether it is pressed (aria-pressed true or false). */
export type SubNavItem = { id?: string; to?: string; onSelect?: () => void; label: ReactNode; text?: string; current?: boolean; lead?: ReactNode; trail?: ReactNode; count?: ReactNode; title?: string; nested?: boolean; disabled?: boolean };
export type SubNavGroup = { title?: string; items: SubNavItem[] };
/**
 * A page with a side selector (Settings, Campaigns, Audience, Mail routing, Logs' filters, Docs): whatever is nested
 * under a tab is chosen here, never in a second row of tabs. `header` is the page's header (a PageHeader: its title and
 * actions) across the page's width, then a 180px column of rows, in labelled groups where they have names, 64px from the
 * page's content. Both are inside the page's one width, so the page starts and ends where every page does. Where two
 * columns don't fit (a phone, a tablet, a narrow window: a container query) the column becomes a picker under the
 * header. `top` sits over the groups (a search field); `after` under them (a loading state, "Nothing matches"); the
 * picker lists `pickerGroups` (default: the groups) and, when no row is shown, `fallback` as its value; `picker`
 * replaces it (filters keep their own controls on a phone). Without `header`, `title` stands over the column and the
 * content starts level with it (Docs): h1 when the title is the page's, a plain label when the page has its own.
 * `busy` names what is loading while the content is a skeleton (as LoadingRegion does for a whole page).
 */
export function SubNav({ header, title, titleAs = 'h1', label, groups, top, after, pickerGroups = groups, fallback, picker, replace = false, scrollRef, main = 'div', busy, inSidebar = false, children, className }: {
  header?: ReactNode; busy?: string; title?: ReactNode; titleAs?: 'h1' | 'div'; label: string; groups: SubNavGroup[]; top?: ReactNode; after?: ReactNode; pickerGroups?: SubNavGroup[]; fallback?: string; picker?: ReactNode;
  replace?: boolean; scrollRef?: Ref<HTMLDivElement>; main?: 'div' | 'main'; children: ReactNode; className?: string;
  /** The shell's sidebar lists these rows as the page's nested rows (ShellSidebar.tsx): from 900px the column and the
   *  picker are not drawn and the content takes the page's width. Below 900px nothing changes. Omit `header` when the
   *  content brings its own. */
  inSidebar?: boolean;
}) {
  const navigate = useNavigate();
  const compact = useCompactShell();
  const bySidebar = inSidebar && !compact;
  const Title = titleAs, Main = main;
  const listed = pickerGroups.flatMap(group => group.items);
  const current = listed.find(item => item.current);
  const text = (item: SubNavItem) => item.text ?? (typeof item.label === 'string' ? item.label : item.to ?? '');
  const shown = groups.flatMap(group => group.items);
  // A row's identity: its id, its address, or (a button given neither) its place in its own list.
  const idIn = (list: SubNavItem[]) => (item: SubNavItem) => item.id ?? item.to ?? `#${list.indexOf(item)}`;
  const id = idIn(listed), rowId = idIn(shown);
  const choose = (value: string) => { const item = listed.find(each => id(each) === value); if (item?.onSelect) item.onSelect(); else if (item?.to) navigate(item.to, { replace }); };
  const row = (item: SubNavItem) => {
    const inner = <>{item.lead}<span className="ui-subnav__text">{item.label}</span>{item.trail}{item.count != null && <span className="ui-subnav__count">{item.count}</span>}</>;
    const shared = { className: cx('ui-subnav__row', item.nested && 'ui-subnav__row--nested'), title: item.title };
    return item.to != null && !item.disabled
      ? <Link key={rowId(item)} {...shared} to={item.to} replace={replace} aria-current={item.current ? 'page' : undefined}>{inner}</Link>
      : <button key={rowId(item)} type="button" {...shared} aria-pressed={Boolean(item.current)} disabled={item.disabled} onClick={item.onSelect}>{inner}</button>;
  };
  return <div data-component="SubNav" className={cx('ui-subnav-frame', header != null && 'ui-subnav-frame--head', bySidebar && 'ui-subnav-frame--sidebar', className)}><div className={cx('ui-subnav-layout', header != null && 'ui-subnav-layout--head')}>
    {header != null ? <div className="ui-subnav__head">{header}</div> : !bySidebar && <Title className="ui-subnav__title">{title}</Title>}
    {!bySidebar && <div className="ui-subnav">
      {top && <div className="ui-subnav__top">{top}</div>}
      <div className="ui-subnav__scroll" ref={scrollRef}><nav aria-label={label}>
        {groups.map((group, index) => <div key={group.title ?? index} className="ui-subnav__group">{group.title != null && <h2 className="ui-subnav__label">{group.title}</h2>}
          {group.items.map(row)}
        </div>)}
        {after}
      </nav></div>
    </div>}
    {!bySidebar && <div className="ui-subnav__picker">{picker ?? <select className="ui-input ui-select-trigger ui-native-select" aria-label={label} value={current ? id(current) : ''} onChange={event => choose(event.target.value)}>
      {!current && <option value="" disabled>{fallback ?? ''}</option>}
      {pickerGroups.map((group, index) => { const options = group.items.map(item => <option key={id(item)} value={id(item)} disabled={item.disabled}>{item.nested ? `\u2003${text(item)}` : text(item)}</option>); return group.title != null ? <optgroup key={group.title} label={group.title}>{options}</optgroup> : <Fragment key={index}>{options}</Fragment>; })}
    </select>}</div>}
    <Main className="ui-subnav-main" aria-busy={busy != null || undefined}>{busy != null && <span role="status" className="sr-only">{busy}</span>}{children}</Main>
  </div></div>;
}

/**
 * A notice across the top of every dashboard page (the account's standing, an empty balance, sending not set up):
 * its tone's icon, a bold line (`title`) over a muted one (`body`), and one `action` (a small ButtonLink or
 * Button) or a dismiss button. Each line holds one line's height, so `title` may be a skeleton until it loads and
 * nothing under the banner moves when it does; `fullTitle` says a title cut by its ellipsis whole, on hover. `role` is
 * status unless the notice stops something (alert). Styles: .standing-banner in styles/ui.css.
 */
export type BannerProps = { tone: Tone; icon: LucideIcon; title: ReactNode; fullTitle?: string; body?: ReactNode; action?: ReactNode; onDismiss?: () => void; className?: string } & Omit<HTMLAttributes<HTMLDivElement>, 'title' | 'children' | 'className'>;
export function Banner({ tone, icon: Glyph, title, fullTitle, body, action, onDismiss, className, role = 'status', ...rest }: BannerProps) {
  const fix = isValidElement<{ className?: string }>(action) ? cloneElement(action, { className: cx(action.props.className, 'standing-banner__fix') }) : action;
  return <div data-component="Banner" {...rest} role={role} className={cx('standing-banner', className, `ui-tone--${tone}`)}>
    {/* The glyph at Lucide's own stroke, as the tone's ink beside a bold line. */}
    <Glyph className="standing-banner__icon" size={16} aria-hidden="true" />
    <div className="standing-banner__text">
      <p className="standing-banner__what" title={fullTitle}>{title}</p>
      {body != null && <p className="standing-banner__did">{body}</p>}
    </div>
    {fix}
    {onDismiss && <IconButton className="standing-banner__dismiss" size="sm" label="Dismiss" onClick={onDismiss}><Icon icon={X} size="md" /></IconButton>}
  </div>;
}
