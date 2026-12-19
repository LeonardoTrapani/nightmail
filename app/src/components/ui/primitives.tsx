import { Children, Fragment, cloneElement, createContext, forwardRef, isValidElement, useCallback, useContext, useEffect, useId, useLayoutEffect, useRef, useState, type AnchorHTMLAttributes, type ButtonHTMLAttributes, type CSSProperties, type HTMLAttributes, type InputHTMLAttributes, type ReactElement, type ReactNode, type RefObject, type TextareaHTMLAttributes } from 'react';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import * as SelectPrimitive from '@radix-ui/react-select';
import * as DropdownPrimitive from '@radix-ui/react-dropdown-menu';
import * as CheckboxPrimitive from '@radix-ui/react-checkbox';
import * as SwitchPrimitive from '@radix-ui/react-switch';
import { ArrowLeft, Check, ChevronDown, ChevronLeft, ChevronRight, Copy, LoaderCircle, MoreHorizontal, Search, X, type LucideIcon } from 'lucide-react';
import { Link, useLocation, useNavigate, type LinkProps } from 'react-router';
import { label as formatLabel } from '../../lib/format';
import { ApiError, errorText, permissionCodes, tooBroadCode, tryAgain } from '../../data/types';
import { PrivateAddress } from '../PrivateAddress';
import { usePhone, useTouch } from '../../lib/media';
import { Tooltip } from './tooltip';
import { SkeletonText, PaginationSkeleton, ControlSkeleton } from './skeleton';
import { Sheet, SheetOpenEffects, useSheetDrag } from './sheet';
import { isDuplicateSubmission } from '../../lib/single-flight';
import { readStorage, removeStorage, writeStorage } from '../../lib/storage';
import { useDialogAnalytics, useFieldErrorAnalytics } from '../Analytics';
import { Icon } from './icon';
import { cx } from './cx';

export type Tone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';
export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
export type ButtonSize = 'sm' | 'md';
/** A button's classes, for a control that must be another element and look like one (Button, ButtonLink, CopyButton). */
export const buttonClass = (variant: ButtonVariant = 'secondary', size: ButtonSize = 'md', className?: string) => cx('ui-button', `ui-button--${variant}`, `ui-button--${size}`, className);
export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; size?: ButtonSize; loading?: boolean };
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button({ variant, size, loading, disabled, className, children, type = 'button', ...props }, ref) {
  return <button data-component="Button" {...props} ref={ref} type={type} disabled={disabled || loading} aria-busy={loading || undefined} className={buttonClass(variant, size, className)}>{loading && <Icon icon={LoaderCircle} size="sm" className="ui-spinner" />}{children}</button>;
});
/** A link drawn as a Button: `to` goes somewhere in the dashboard (a router Link), `href` anywhere else (a plain anchor). */
type ButtonLook = { variant?: ButtonVariant; size?: ButtonSize; className?: string };
export type ButtonLinkProps = ButtonLook & ((Omit<LinkProps, 'className'> & { href?: never }) | (Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'className'> & { href: string; to?: never }));
export const ButtonLink = forwardRef<HTMLAnchorElement, ButtonLinkProps>(function ButtonLink({ variant, size, className, ...props }, ref) {
  const classes = buttonClass(variant, size, className);
  return props.href === undefined ? <Link data-component="ButtonLink" {...props as LinkProps} ref={ref} className={classes} /> : <a data-component="ButtonLink" {...props} ref={ref} className={classes} />;
});
/** A key to press (⌘K, Esc, ↵), as a small mono cap; hidden on touch screens, which have no keyboard (ui.css, .ui-kbd). */
export function Kbd({ className, ...props }: HTMLAttributes<HTMLElement>) {
  return <kbd {...props} className={cx('ui-kbd', className)} />;
}
export const IconButton = forwardRef<HTMLButtonElement, ButtonProps & { label: string }>(function IconButton({ label, className, variant = 'ghost', loading, children, ...props }, ref) {
  // Its label shows as the dashboard's tooltip on hover and keyboard focus. A caller's title (for example why the action
  // is unavailable) wins over the label and stays the browser's own, as does a disabled button's: a disabled button
  // gets no pointer events, so only the browser can say what it is.
  const native = props.title != null || props.disabled;
  const button = <Button data-component="IconButton" {...props} ref={ref} variant={variant} loading={loading} aria-label={label} title={native ? props.title ?? label : undefined} className={cx('ui-icon-button', className)}>{loading ? null : children}</Button>;
  return native ? button : <Tooltip content={label} describe={false}>{button}</Tooltip>;
});
// Inside a dialog on a touch screen a field never focuses itself (Dialog provides false): its autoFocus would raise the
// keyboard over the sheet as it opens, which is what Dialog's own first focus avoids there (DIALOG_FIELD).
const FieldAutoFocus = createContext(true);
export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input({ className, autoFocus, ...props }, ref) {
  const focusable = useContext(FieldAutoFocus);
  return <input data-component="Input" {...props} autoFocus={autoFocus && focusable} ref={ref} className={cx('ui-input', className)} />;
});
// A field for a secret or a write-only capability (an endpoint URL with its token, a header value): marked so staff UI
// notes refuse it and black it out (features/ui-notes), and kept out of autofill.
export const SecretInput = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function SecretInput(props, ref) {
  return <Input data-sensitive autoComplete="off" spellCheck={false} {...props} ref={ref} />;
});
// A list's search box: the magnifier, type=search and the shared width (.search-box). Props go to the input.
export const SearchField = forwardRef<HTMLInputElement, Omit<InputHTMLAttributes<HTMLInputElement>, 'type'>>(function SearchField({ className, ...props }, ref) {
  return <div data-component="SearchField" className={cx('search-box', className)}><Icon icon={Search} size="md" /><Input {...props} ref={ref} type="search" /></div>;
});
export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea({ className, autoFocus, ...props }, ref) {
  const focusable = useContext(FieldAutoFocus);
  return <textarea data-component="Textarea" {...props} autoFocus={autoFocus && focusable} ref={ref} className={cx('ui-input', 'ui-textarea', className)} />;
});
/** `errorCode`: which rule refused it, for analytics (a constant, never the value). `pulse`: bump it to flash the error again,
 *  as when a form is submitted unchanged and its error would otherwise just sit there. */
export function Field({ label, htmlFor, error, errorCode, pulse = 0, hint, children }: { label: ReactNode; htmlFor?: string; error?: ReactNode; errorCode?: string; pulse?: number; hint?: ReactNode; children: ReactNode }) {
  const generatedId = useId();
  const onlyChild = Children.count(children) === 1 && isValidElement(children) && children.type !== Fragment && !(typeof children.type === 'string' && ['div', 'span', 'section'].includes(children.type)) ? children as ReactElement<{ id?: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean }> : null;
  useFieldErrorAnalytics(error, label, htmlFor ?? onlyChild?.props.id, error ? errorCode : undefined);
  const id = htmlFor ?? onlyChild?.props.id ?? generatedId;
  const descriptionId = `${id}-description`;
  return <div data-component="Field" className="ui-field"><label className="ui-field__label" htmlFor={id}>{label}</label>{onlyChild ? cloneElement(onlyChild, { id, 'aria-invalid': error ? true : onlyChild.props['aria-invalid'], 'aria-describedby': [onlyChild.props['aria-describedby'], error || hint ? descriptionId : null].filter(Boolean).join(' ') || undefined }) : children}{(error || hint) && <div key={error ? pulse : undefined} id={descriptionId} className={cx('ui-field__hint', Boolean(error) && 'ui-field__error', Boolean(error) && pulse > 0 && 'ui-field__error--pulse')} role={error ? 'alert' : undefined}>{error || hint}</div>}</div>;
}
// A label may be any node (the menu and the trigger render it); `text` is its plain form for the phone's native picker, which can't
// show a node. `mask`: string labels are email addresses, shown through PrivateAddress (blurred until hovered or focused, like every
// address); the native picker on a touch screen can't blur them.
export type SelectOption = { value: string; label: ReactNode; text?: string; disabled?: boolean };
export type SelectProps = { value: string; onValueChange: (value: string) => void; options: SelectOption[]; mask?: boolean; menuClassName?: string; placeholder?: string; id?: string; name?: string; disabled?: boolean; required?: boolean; 'aria-label'?: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean; className?: string };
function SheetSelect({ value, onValueChange, options, shown, placeholder, id, name, disabled, className, menuClassName, aria }: { value: string; onValueChange: (value: string) => void; options: SelectOption[]; shown: (option: SelectOption) => ReactNode; placeholder: string; id?: string; name?: string; disabled?: boolean; className?: string; menuClassName?: string; aria: Pick<SelectProps, 'aria-label' | 'aria-describedby' | 'aria-invalid'> }) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const current = options.find(option => option.value === value);
  return <>
    <button ref={trigger} type="button" data-component="Select" {...aria} id={id} aria-haspopup="dialog" aria-expanded={open} disabled={disabled} className={cx('ui-input', 'ui-select-trigger', className)} data-placeholder={current ? undefined : ''} onClick={() => setOpen(true)}><span>{current ? shown(current) : placeholder}</span><span aria-hidden="true"><Icon icon={ChevronDown} size="sm" /></span></button>
    {name && <input type="hidden" name={name} value={value} />}
    <Sheet open={open} onOpenChange={setOpen} title={aria['aria-label'] ?? placeholder} className="ui-action-sheet" returnFocus={trigger}>
      <div className={cx('ui-action-sheet__items', menuClassName)} role="group" aria-label={aria['aria-label'] ?? placeholder}>{options.map(option => <button key={option.value} type="button" aria-pressed={option.value === value} disabled={option.disabled} className="ui-action-sheet__item" onClick={() => { setOpen(false); onValueChange(option.value); }}><span className="ui-action-sheet__label">{shown(option)}</span>{option.value === value && <Icon icon={Check} size="sm" />}</button>)}</div>
      <button type="button" className="ui-action-sheet__item ui-action-sheet__cancel" onClick={() => setOpen(false)}>Cancel</button>
    </Sheet>
  </>;
}
const optionText = (option: SelectOption) => option.text ?? (typeof option.label === 'string' ? option.label : option.value);
export function Select({ value, onValueChange, options, mask = false, menuClassName, placeholder = 'Select…', id, name, disabled, required, className, ...aria }: SelectProps) {
  const shown = (option: SelectOption) => mask && typeof option.label === 'string' ? <PrivateAddress value={option.label} /> : option.label;
  const emptyValue = useId();
  const hasEmptyOption = options.some(option => option.value === '');
  const touch = useTouch();
  // Touch screens get the platform's own picker (the iOS wheel, Android's list): bigger targets, no zoom, no popover. Options a
  // native list can't draw (addresses to blur, rich labels) get a bottom sheet of the same rows instead.
  if (touch && (mask || options.some(option => typeof option.label !== 'string'))) return <SheetSelect value={value} onValueChange={onValueChange} options={options} shown={shown} placeholder={placeholder} id={id} name={name} disabled={disabled} className={className} menuClassName={menuClassName} aria={aria} />;
  if (touch) {
    const known = options.some(option => option.value === value);
    return <select data-component="Select" {...aria} id={id} name={name} disabled={disabled} required={required} className={cx('ui-input', 'ui-select-trigger', 'ui-native-select', className)} value={known ? value : ''} data-placeholder={known ? undefined : ''} onChange={event => onValueChange(event.target.value)}>{!known && <option value="" disabled hidden>{placeholder}</option>}{options.map(option => <option key={option.value} value={option.value} disabled={option.disabled}>{optionText(option)}</option>)}</select>;
  }
  return <SelectPrimitive.Root value={value === '' && hasEmptyOption ? emptyValue : value} onValueChange={next => onValueChange(next === emptyValue ? '' : next)} name={name} disabled={disabled} required={required}><SelectPrimitive.Trigger data-component="Select" {...aria} id={id} className={cx('ui-input', 'ui-select-trigger', className)} onPointerEnter={event => { const label = event.currentTarget.firstElementChild, selected = options.find(option => option.value === value); event.currentTarget.title = !mask && label && selected && label.scrollWidth > label.clientWidth ? optionText(selected) : ''; }}><SelectPrimitive.Value placeholder={placeholder} /><SelectPrimitive.Icon><Icon icon={ChevronDown} size="sm" /></SelectPrimitive.Icon></SelectPrimitive.Trigger><SelectPrimitive.Portal><SelectPrimitive.Content className={cx('ui-popover', 'ui-select-content', menuClassName)} position="popper" sideOffset={4}><SelectPrimitive.ScrollUpButton className="ui-select-scroll"><Icon icon={ChevronDown} size="sm" className="ui-rotate" /></SelectPrimitive.ScrollUpButton><SelectPrimitive.Viewport>{options.map(option => <SelectPrimitive.Item key={option.value} value={option.value === '' ? emptyValue : option.value} disabled={option.disabled} className="ui-select-item"><SelectPrimitive.ItemText>{shown(option)}</SelectPrimitive.ItemText><SelectPrimitive.ItemIndicator><Icon icon={Check} size="sm" /></SelectPrimitive.ItemIndicator></SelectPrimitive.Item>)}</SelectPrimitive.Viewport><SelectPrimitive.ScrollDownButton className="ui-select-scroll"><Icon icon={ChevronDown} size="sm" /></SelectPrimitive.ScrollDownButton></SelectPrimitive.Content></SelectPrimitive.Portal></SelectPrimitive.Root>;
}
type CheckProps = { checked: boolean; onCheckedChange: (checked: boolean) => void; label: ReactNode; disabled?: boolean; id?: string; name?: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean };
type SwitchProps = CheckProps & { row?: boolean; className?: string; title?: string; 'aria-keyshortcuts'?: string };
export function Checkbox({ checked, onCheckedChange, label, disabled, id: suppliedId, ...props }: CheckProps) {
  const generatedId = useId();
  const id = suppliedId ?? generatedId;
  return <div data-component="Checkbox" className="ui-check-field"><CheckboxPrimitive.Root {...props} id={id} checked={checked} onCheckedChange={value => onCheckedChange(value === true)} disabled={disabled} className="ui-checkbox"><CheckboxPrimitive.Indicator><Icon icon={Check} size="xs" /></CheckboxPrimitive.Indicator></CheckboxPrimitive.Root><label htmlFor={id}>{label}</label></div>;
}
/** `row`: the whole row is the control, its label first and the switch after it only showing the state (privacy mode in
 *  the sidebar): a toggle button (aria-pressed), styled by `className`. */
export function Switch({ checked, onCheckedChange, label, disabled, id: suppliedId, row = false, className, ...props }: SwitchProps) {
  const generatedId = useId();
  const id = suppliedId ?? generatedId;
  const state = checked ? 'checked' : 'unchecked';
  if (row) return <button data-component="Switch" type="button" {...props} id={suppliedId} aria-pressed={checked} disabled={disabled} className={className} onClick={() => onCheckedChange(!checked)}>
    <span>{label}</span>
    <span className="ui-switch" data-state={state} aria-hidden="true"><span className="ui-switch__thumb" data-state={state} /></span>
  </button>;
  return <div data-component="Switch" className={cx('ui-check-field', className)}><SwitchPrimitive.Root {...props} id={id} checked={checked} onCheckedChange={onCheckedChange} disabled={disabled} className="ui-switch"><SwitchPrimitive.Thumb className="ui-switch__thumb" /></SwitchPrimitive.Root><label htmlFor={id}>{label}</label></div>;
}
// A segmented control: a few views of one thing, or one list's filter, side by side on a track, the chosen one on a
// pill (the Console's SegmentedControl). It is never navigation: what is nested under a page's tab is chosen in the
// page's side selector (SubNav). A count of null is one still loading: its slot is drawn empty, so a page can reserve
// the count's width (min-width on .ui-tab__count) and the segments after it never move when it arrives.
export function Tabs({ value, onValueChange, items, label = 'Sections', disabled = false }: { value: string; onValueChange: (value: string) => void | boolean | Promise<void | boolean>; items: { value: string; label: string; count?: number | null }[]; label?: string; disabled?: boolean }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const activating = useRef(false);
  const [focusTarget, setFocusTarget] = useState<string | null>(null);
  useEffect(() => {
    if (disabled || focusTarget === null || value !== focusTarget) return;
    const tab = refs.current[items.findIndex(item => item.value === focusTarget)];
    if (tab && (tab.parentElement?.contains(document.activeElement) || document.activeElement === document.body)) tab.focus();
    setFocusTarget(null);
  }, [disabled, focusTarget, items, value]);
  async function activate(index: number) {
    if (disabled || activating.current) return;
    activating.current = true;
    try {
      const accepted = await onValueChange(items[index].value);
      // Restore focus after React commits both the selected mode and the enabled controls.
      setFocusTarget(accepted === false ? value : items[index].value);
    } finally { activating.current = false; }
  }
  // One pill behind the chosen segment slides to the next one (200 ms); it lands without moving on first paint and when
  // a segment's width changes (a count, the web font). At rest it is placed by layout (left, top, width), whose box the
  // browser snaps to whole device pixels. Only the slide is a transform, from where it was to its place.
  const marker = useRef<HTMLSpanElement>(null);
  const placed = useRef<{ left: number; top: number; width: number } | null>(null);
  const index = items.findIndex(item => item.value === value), order = items.map(item => item.value).join('\n');
  useLayoutEffect(() => {
    const place = (animate: boolean) => {
      const bar = marker.current, tab = refs.current[index];
      if (!bar) return;
      // Layout offsets inside the list (which scrolls with them), untouched by any scale on an ancestor (a dialog opening).
      const at = tab ? { left: tab.offsetLeft, top: tab.offsetTop, width: tab.offsetWidth } : null;
      const was = placed.current;
      if (at && was && at.left === was.left && at.top === was.top && at.width === was.width) return;
      // Mid-slide, it carries on from where it is now, not from where it was going.
      const from = animate && was && at ? (() => { const list = bar.parentElement!.getBoundingClientRect(), now = bar.getBoundingClientRect(), scale = list.width / bar.parentElement!.offsetWidth || 1; return { left: (now.left - list.left) / scale + bar.parentElement!.scrollLeft, width: now.width / scale }; })() : null;
      bar.getAnimations().forEach(running => running.cancel());
      placed.current = at;
      bar.style.opacity = at ? '1' : '0';
      // Until the pill is placed (a prerendered page before it hydrates) the chosen segment draws its own (ui.css).
      bar.parentElement!.toggleAttribute('data-ready', Boolean(at));
      if (!at) return;
      Object.assign(bar.style, { left: `${at.left}px`, top: `${at.top}px`, width: `${at.width}px` });
      if (from && at.width > 0 && !matchMedia('(prefers-reduced-motion: reduce)').matches)
        bar.animate([{ transform: `translateX(${from.left - at.left}px) scaleX(${from.width / at.width})` }, { transform: 'none' }], { duration: 200, easing: 'cubic-bezier(.2, .8, .2, 1)' });
    };
    place(true);
    // A row too long for its width scrolls sideways: the selected tab comes fully into view (moved to with the keyboard,
    // or first shown past the row's right edge). Only the row scrolls, never the page; the last pixel a whole-pixel
    // pill can stick out by isn't a long row.
    const list = marker.current?.parentElement, tab = refs.current[index];
    if (list && tab && list.scrollWidth - list.clientWidth > 1) {
      const inset = parseFloat(getComputedStyle(list).paddingInlineStart) || 0;
      const left = tab.offsetLeft - inset, right = tab.offsetLeft + tab.offsetWidth + inset - list.clientWidth;
      if (list.scrollLeft > left) list.scrollLeft = left; else if (list.scrollLeft < right) list.scrollLeft = right;
    }
    const observer = new ResizeObserver(() => place(false));
    for (const tab of refs.current) if (tab) observer.observe(tab);
    return () => observer.disconnect();
  }, [index, order]);
  return <div data-component="Tabs" className="ui-tabs ui-tabs--marker" role="tablist" aria-label={label}><span ref={marker} className="ui-tabs__marker" aria-hidden="true" />{items.map((item, index) => <button key={item.value} ref={node => { refs.current[index] = node; }} type="button" role="tab" disabled={disabled} aria-selected={value === item.value} tabIndex={value === item.value ? 0 : -1} className="ui-tab" onClick={() => void activate(index)} onKeyDown={event => { const next = event.key === 'ArrowRight' ? (index + 1) % items.length : event.key === 'ArrowLeft' ? (index + items.length - 1) % items.length : event.key === 'Home' ? 0 : event.key === 'End' ? items.length - 1 : null; if (next !== null) { event.preventDefault(); void activate(next); } }}>{item.label}{item.count === null ? <span className="ui-tab__count" aria-hidden="true" /> : item.count !== undefined && <span className="ui-tab__count">{item.count.toLocaleString()}</span>}</button>)}</div>;
}
// `sensitive`: the dialog shows a secret (a one-time key, a signing secret, an invitation link). Staff UI notes can't be
// left inside it and capture none of it (features/ui-notes).
// `dismissible={false}`: Escape, an outside click and a sheet swipe don't close it, so a secret shown once isn't lost by accident.
// What a dialog focuses when it opens with a form in it: the first text field, never the close button (a phone's
// keyboard would open for it, so a touch screen focuses the dialog itself).
const DIALOG_FIELD = '.ui-dialog__body :is(input:not([type=hidden], [type=file], [type=checkbox], [type=radio], [type=button], [type=submit], [disabled]), textarea:not([disabled]), select:not([disabled]), [role=combobox]:not([disabled]))';
/** `analytics`: the dialog's name in dashboard analytics (lib/analytics.ts), when its title isn't plain text or holds data. */
/** `status`: a dot or badge beside the title; `actions`: quiet controls in the header (copy, open); `size="lg"`: 720px for a
 * dialog that carries a lot (key details, a delivery), a full-height sheet on a phone. The header and footer stay put
 * while the body scrolls. `returnFocus`: where focus goes on close when the dialog replaced another one (its opener is gone), such
 * as a row's details giving way to Revoke. */
export type DialogProps = { open: boolean; onOpenChange: (open: boolean) => void; title: ReactNode; description?: ReactNode; children: ReactNode; footer?: ReactNode; className?: string; sensitive?: boolean; dismissible?: boolean; analytics?: string; status?: ReactNode; actions?: ReactNode; size?: 'md' | 'lg'; returnFocus?: RefObject<HTMLElement | null> };
export function Dialog({ open, onOpenChange, title, description, children, footer, className, sensitive, dismissible = true, analytics, status, actions, size = 'md', returnFocus: returnTo }: DialogProps) {
  useDialogAnalytics(open, title, analytics);
  const returnFocus = useRef<HTMLElement | null>(null);
  const descriptionId = useId();
  // On a phone the dialog is a bottom sheet: in thumb reach, above the keyboard, swiped down to close.
  const sheet = usePhone(), touch = useTouch();
  const drag = useSheetDrag(() => onOpenChange(false), sheet && dismissible);
  // Native input autofocus can precede Radix's callback; retain the external opener, not the mounted input.
  return <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}><DialogPrimitive.Portal><DialogPrimitive.Overlay className="ui-dialog-overlay" /><DialogPrimitive.Content data-component="Dialog" data-sensitive={sensitive || undefined} {...drag} onEscapeKeyDown={dismissible ? undefined : event => event.preventDefault()} onInteractOutside={dismissible ? undefined : event => event.preventDefault()} className={cx('ui-dialog', size === 'lg' && 'ui-dialog--lg', sheet && 'ui-dialog--sheet', className)} aria-describedby={description ? descriptionId : undefined} onFocusCapture={event => { const previous = event.relatedTarget; if (previous instanceof HTMLElement && previous !== document.body && !event.currentTarget.contains(previous)) returnFocus.current = previous; }} onOpenAutoFocus={event => { const focused = document.activeElement; const dialog = event.target; if (focused instanceof HTMLElement && (!(dialog instanceof HTMLElement) || !dialog.contains(focused))) returnFocus.current = focused; if (dialog instanceof HTMLElement && !dialog.contains(focused)) { event.preventDefault(); (touch ? null : dialog.querySelector<HTMLElement>(DIALOG_FIELD))?.focus(); if (!dialog.contains(document.activeElement)) dialog.focus(); } }} onCloseAutoFocus={event => { const target = returnTo?.current?.isConnected ? returnTo.current : returnFocus.current; if (target?.isConnected) { event.preventDefault(); target.focus(); } }}>{sheet && <><SheetOpenEffects /><div className="ui-sheet__grab" aria-hidden="true"><span /></div></>}<div className="ui-dialog__header"><div className="ui-dialog__heading">{status}<DialogPrimitive.Title className="ui-dialog__title">{title}</DialogPrimitive.Title></div>{actions && <div className="ui-dialog__actions">{actions}</div>}<DialogPrimitive.Close asChild><IconButton label="Close dialog"><Icon icon={X} size="md" /></IconButton></DialogPrimitive.Close></div>{description && <DialogPrimitive.Description id={descriptionId} className="ui-dialog__description">{description}</DialogPrimitive.Description>}<FieldAutoFocus.Provider value={!touch}><div className="ui-dialog__body">{children}</div>{footer && <div className="ui-dialog__footer">{footer}</div>}</FieldAutoFocus.Provider></DialogPrimitive.Content></DialogPrimitive.Portal></DialogPrimitive.Root>;
}
const actionFailed = 'Couldn’t complete the action. Try again.';
export function ConfirmDialog({ open, onOpenChange, title, description, confirmLabel = 'Confirm', onConfirm, pending, danger = false, className, returnFocus }: { open: boolean; onOpenChange: (open: boolean) => void; title: string; description: ReactNode; confirmLabel?: string; onConfirm: () => void | Promise<unknown>; pending?: boolean; danger?: boolean; className?: string; returnFocus?: RefObject<HTMLElement | null> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) setError(null); }, [open]);
  const working = pending || busy;
  // One confirm at a time: a second press before the first answers (busy disables the button a render later) is ignored,
  // and a write the mutation guard drops (lib/single-flight.ts) isn't shown as an error; the first one closes the dialog.
  const confirming = useRef(false);
  async function confirm() { if (confirming.current) return; confirming.current = true; setBusy(true); setError(null); try { await onConfirm(); onOpenChange(false); } catch (cause) { if (isDuplicateSubmission(cause)) return; setError(cause ?? new Error(actionFailed)); } finally { confirming.current = false; setBusy(false); } }
  return <Dialog open={open} onOpenChange={next => { if (!working) onOpenChange(next); }} className={className} returnFocus={returnFocus} title={title} status={danger ? <span className="ui-dialog__dot ui-tone--danger" aria-hidden="true" /> : undefined} description={description} footer={<><Button disabled={working} onClick={() => onOpenChange(false)}>{confirmLabel.startsWith('Cancel') ? 'Go back' : 'Cancel'}</Button><Button variant={danger ? 'danger' : 'primary'} loading={working} onClick={confirm}>{confirmLabel}</Button></>}>{error ? <Alert tone="danger"><ErrorText error={error} fallback={actionFailed} /></Alert> : null}</Dialog>;
}
export type MenuItem = { label: string; onSelect: () => void; icon?: ReactNode; destructive?: boolean; disabled?: boolean; hint?: ReactNode };
// side: where the menu opens from its trigger (below by default; a vertical rail's menus open to its right). offset: the
// gap to the trigger (a rail's menus clear the rail itself, not only the button).
export function DropdownMenu({ items, label = 'More actions', trigger, title, align = 'end', side, offset, onOpenChange }: { items: MenuItem[]; label?: string; trigger?: ReactNode; title?: ReactNode; align?: 'start' | 'end'; side?: 'top' | 'right' | 'bottom' | 'left'; offset?: number; onOpenChange?: (open: boolean) => void }) {
  const phone = usePhone();
  const [open, setOpen] = useState(false);
  const opener = useRef<HTMLElement | null>(null);
  const changeOpen = (next: boolean) => {
    if (next && onOpenChange && !items.length) return;
    setOpen(next);
    onOpenChange?.(next);
  };
  // A phone gets an action sheet: full-width rows at the bottom of the screen, and Cancel.
  if (phone) {
    const show = (event: { currentTarget: HTMLElement }) => { opener.current = event.currentTarget; changeOpen(true); };
    const button = trigger && isValidElement(trigger) ? cloneElement(trigger as ReactElement<{ onClick?: (event: { currentTarget: HTMLElement }) => void }>, { onClick: show }) : <IconButton label={label} onClick={show}><Icon icon={MoreHorizontal} size="md" /></IconButton>;
    return <>{button}<ActionSheet open={open} onOpenChange={changeOpen} title={title ?? label} items={items} returnFocus={opener} /></>;
  }
  return <DropdownPrimitive.Root open={onOpenChange ? open : undefined} onOpenChange={onOpenChange ? changeOpen : undefined}><DropdownPrimitive.Trigger asChild>{trigger ?? <IconButton label={label}><Icon icon={MoreHorizontal} size="md" /></IconButton>}</DropdownPrimitive.Trigger><DropdownPrimitive.Portal><DropdownPrimitive.Content align={align} side={side} sideOffset={offset ?? (side === 'right' || side === 'left' ? 8 : 4)} className="ui-popover ui-menu">{items.map((item, index) => <DropdownPrimitive.Item key={`${item.label}-${index}`} onSelect={item.onSelect} disabled={item.disabled} className={cx('ui-menu-item', item.destructive && 'ui-menu-item--danger')}><span className="ui-menu-icon">{item.icon}</span>{item.hint ? <span className="ui-action-sheet__label">{item.label}<span className="ui-action-sheet__hint">{item.hint}</span></span> : item.label}</DropdownPrimitive.Item>)}</DropdownPrimitive.Content></DropdownPrimitive.Portal></DropdownPrimitive.Root>;
}
// The actions run once the sheet has started closing, so a confirmation they open takes focus cleanly.
export function ActionSheet({ open, onOpenChange, title, items, returnFocus }: { open: boolean; onOpenChange: (open: boolean) => void; title: ReactNode; items: MenuItem[]; returnFocus?: RefObject<HTMLElement | null> }) {
  return <Sheet open={open} onOpenChange={onOpenChange} title={title} className="ui-action-sheet" returnFocus={returnFocus}>
    <div className="ui-action-sheet__items" role="group">{items.map((item, index) => <button key={`${item.label}-${index}`} type="button" disabled={item.disabled} className={cx('ui-action-sheet__item', item.destructive && 'ui-action-sheet__item--danger')} onClick={() => { onOpenChange(false); setTimeout(item.onSelect, 0); }}>{item.icon && <span className="ui-menu-icon">{item.icon}</span>}<span className="ui-action-sheet__label">{item.label}{item.hint && <span className="ui-action-sheet__hint">{item.hint}</span>}</span></button>)}</div>
    <button type="button" className="ui-action-sheet__item ui-action-sheet__cancel" onClick={() => onOpenChange(false)}>Cancel</button>
  </Sheet>;
}
// On a phone every table renders as a list of cards, from the same column definitions (so a route skeleton and its loaded
// table always agree). A column's `card` slot places it: `title` (line 1, the row's link), `aside` (line 1, right),
// `line` (a muted line of its own), `inline` (joins the line above), `field` (a line with the column's label first),
// `end` (a control on the right, such as a row menu) or `hide`. Unset: the first column is the title, a column without a
// label is `end`, the rest are fields. `cardRender` replaces a column's cell in the card only; `table: false` keeps a
// column out of the table (a fact the table shows inside another cell).
export type CardSlot = 'title' | 'aside' | 'line' | 'inline' | 'field' | 'end' | 'hide';
export type Column<T> = { key: string; label: ReactNode; render: (row: T) => ReactNode; width?: string | number; align?: 'left' | 'right'; skeleton?: ReactNode; card?: CardSlot; cardRender?: (row: T) => ReactNode; table?: false };
export type SkeletonColumn = Pick<Column<never>, 'key' | 'label' | 'width' | 'align' | 'skeleton' | 'card' | 'table'>;
type CardShape<C> = { title?: C; aside: C[]; lines: { column: C; labelled: boolean }[][]; end: C[] };
function cardShape<C extends SkeletonColumn>(columns: C[]): CardShape<C> {
  const shape: CardShape<C> = { aside: [], lines: [], end: [] };
  columns.forEach((column, index) => {
    const slot = column.card ?? (index === 0 ? 'title' : column.label === '' || column.label == null ? 'end' : 'field');
    if (slot === 'hide') return;
    if (slot === 'title' && !shape.title) shape.title = column;
    else if (slot === 'aside') shape.aside.push(column);
    else if (slot === 'end') shape.end.push(column);
    else if (slot === 'inline' && shape.lines.length) shape.lines[shape.lines.length - 1].push({ column, labelled: false });
    else shape.lines.push([{ column, labelled: slot === 'field' }]);
  });
  return shape;
}
// Every card of a table is the same height (12 px padding above and below, a 20 px title line, 24 px per further line,
// or the 44 px end control if taller, and the 6 px to the next card: .ui-card in ui.css), so its skeleton, a short page
// and a full page all hold the same space.
const cardHeight = (shape: CardShape<unknown>) => 30 + Math.max(20 + 24 * shape.lines.length, shape.end.length ? 44 : 0);
const cardLabel = (label: ReactNode) => typeof label === 'string' && label ? <span className="ui-card__label">{label}</span> : null;
// onRowIntent: a pointer resting on a row (not crossing it) or focus on it, before the click: warm what the row opens.
// rowHref: rows that open a page are real links. The first cell's content is an <a href> (keyboard, middle-click,
// "open in new tab"); a click anywhere else on the row follows it too, opening a new tab with a modifier or the middle
// button, while links and buttons inside the row keep their own action. Rows without an href use onRowClick (for
// example, opening a dialog). A card's title is the link (or button), stretched over the whole card.
// rowKeys: J and K (↓ and ↑) move a highlight through rows that open something and Enter opens it (lib/row-keys.ts);
// false for a list with keys of its own (the support inbox).
type DataTableProps<T> = { columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string; onRowClick?: (row: T) => void; onRowIntent?: (row: T) => void; onRowFocus?: (row: T) => void; rowHref?: (row: T) => string | null | undefined; rowLabel?: (row: T) => string; selectedId?: string; empty?: ReactNode; loading?: boolean; skeletonRows?: number; minRows?: number; tableRef?: (node: HTMLDivElement | null) => void; className?: string; card?: boolean; rowKeys?: boolean };
export function DataTable<T>(props: DataTableProps<T>) {
  const phone = usePhone();
  return phone && props.card !== false ? <CardList {...props} /> : <Table {...props} />;
}
function Table<T>({ columns: all, rows, rowKey, onRowClick, onRowIntent, onRowFocus, rowHref, rowLabel, selectedId, empty, loading = false, skeletonRows = 5, minRows = 0, tableRef, className, rowKeys = true }: DataTableProps<T>) {
  const columns = all.filter(column => column.table !== false)
  const intent = useRef<number | undefined>(undefined)
  useEffect(() => () => window.clearTimeout(intent.current), [])
  const rest = (row: T) => { window.clearTimeout(intent.current); intent.current = window.setTimeout(() => onRowIntent?.(row), 80) }
  const navigate = useNavigate()
  // The row's own controls keep their click, and so does anything a cell portals out of the row (a menu, a dialog),
  // whose clicks React still bubbles to the row: a menu item must not also open the row's page.
  const own = (event: { target: EventTarget; currentTarget: EventTarget }) => !(event.currentTarget as Node).contains(event.target as Node) || Boolean((event.target as HTMLElement).closest('button, a, input, select, [role="checkbox"], [role="switch"]'))
  const follow = (href: string, event: { metaKey: boolean; ctrlKey: boolean; shiftKey: boolean; button: number }) => { if (event.metaKey || event.ctrlKey || event.shiftKey || event.button === 1) window.open(href, '_blank', 'noopener'); else navigate(href) }
  return <div ref={tableRef} data-component="DataTable" data-row-keys={rowKeys && (rowHref || onRowClick) ? '' : undefined} className={cx('ui-table-scroll', className)} aria-busy={loading || undefined}>
    {loading && <span className="sr-only" role="status">Loading table</span>}
    <table className={cx('ui-table', !loading && rows.length === 0 && 'ui-table--empty')}><thead><tr>{columns.map(column => <th scope="col" key={column.key} data-col={column.key} style={{ width: column.width, textAlign: column.align }}>{column.label}</th>)}</tr></thead>
      <tbody>{loading ? Array.from({ length: skeletonRows }, (_, index) => <tr key={index} aria-hidden="true">{columns.map((column, columnIndex) => <td key={column.key} data-col={column.key} data-skeleton-align={column.align}>{column.skeleton ?? <SkeletonText width={columnIndex === 0 ? '72%' : '58%'} />}</td>)}</tr>) : rows.map(row => { const id = rowKey(row), href = rowHref?.(row) || undefined, clickable = Boolean(href || onRowClick); return <tr key={id} data-row-key={id} data-selected={selectedId === id || undefined} className={href ? 'ui-table__clickable ui-table__linked' : onRowClick ? 'ui-table__clickable' : undefined} tabIndex={!href && onRowClick ? 0 : undefined} onClick={event => { if (own(event)) return; if (href) follow(href, event); else onRowClick?.(row); }} onAuxClick={event => { if (href && event.button === 1 && !own(event)) follow(href, event); }} onKeyDown={event => { if (!href && onRowClick && event.target === event.currentTarget && (event.key === 'Enter' || event.key === ' ')) { event.preventDefault(); onRowClick(row); } }} onPointerEnter={onRowIntent && (() => rest(row))} onPointerLeave={onRowIntent && (() => window.clearTimeout(intent.current))} onPointerDown={onRowIntent && (() => { window.clearTimeout(intent.current); onRowIntent(row); })} onFocus={onRowIntent || onRowFocus ? () => { onRowIntent?.(row); onRowFocus?.(row); } : undefined} data-clickable={clickable || undefined}>{columns.map((column, index) => <td key={column.key} data-col={column.key} data-align={column.align} style={{ textAlign: column.align }}>{href && index === 0 ? <Link className="ui-row-link" to={href} aria-label={rowLabel?.(row)}>{column.render(row)}</Link> : column.render(row)}</td>)}</tr>; })}
        {!loading && rows.length > 0 && rows.length < minRows && <tr className="ui-table-spacer" aria-hidden="true"><td colSpan={columns.length} style={{ height: `calc(${minRows - rows.length} * var(--table-row-height))` }} /></tr>}
      </tbody></table>
    {!loading && rows.length === 0 && <div className="ui-table-empty" style={minRows > 0 ? { minHeight: `calc(${minRows} * var(--table-row-height) + var(--table-head-height))` } : undefined}>{empty ?? <EmptyState title="No results" />}</div>}
  </div>;
}
// A card line is one line; a value cut by its ellipsis says the whole of it on hover (a touch screen has no hover: a linked card opens its page, which shows it in full).
function sayTruncated(event: { target: EventTarget }) {
  const card = event.target instanceof Element ? event.target.closest('.ui-card') : null;
  if (!card) return;
  for (const part of card.querySelectorAll<HTMLElement>('.ui-card__title, .ui-card__segment, button.ui-card__link')) {
    if (part.querySelector('.private-address')) continue;
    part.title = [part, ...part.querySelectorAll<HTMLElement>('*')].some(node => node.scrollWidth > node.clientWidth + 1) ? part.textContent ?? '' : '';
  }
}
function CardList<T>({ columns, rows, rowKey, onRowClick, onRowIntent, onRowFocus, rowHref, selectedId, empty, loading = false, skeletonRows = 5, minRows = 0, tableRef, className, rowKeys = true }: DataTableProps<T>) {
  const shape = cardShape(columns), height = cardHeight(shape);
  const cell = (column: Column<T>, row: T) => (column.cardRender ?? column.render)(row);
  const style = { '--table-row-height': `${height}px` } as CSSProperties;
  return <div ref={tableRef} data-component="DataTable" data-row-keys={rowKeys && (rowHref || onRowClick) ? '' : undefined} className={cx('ui-cards', className)} style={style} aria-busy={loading || undefined}>
    {loading && <span className="sr-only" role="status">Loading list</span>}
    {(loading || rows.length > 0) && <ul className="ui-cards__list" onPointerOver={sayTruncated}>{loading ? Array.from({ length: skeletonRows }, (_, index) => <li key={index} className="ui-card" aria-hidden="true">
      <div className="ui-card__main"><div className="ui-card__head"><span className="ui-card__title"><SkeletonText width="62%" /></span>{shape.aside.length > 0 && <span className="ui-card__aside"><SkeletonText width={56} /></span>}</div>
        {shape.lines.map((_, line) => <div key={line} className="ui-card__line"><SkeletonText width={`${[78, 52, 66, 44][line % 4]}%`} /></div>)}</div>
      {shape.end.length > 0 && <div className="ui-card__end"><ControlSkeleton width={44} /></div>}
    </li>) : rows.map(row => {
      const id = rowKey(row), href = rowHref?.(row) || undefined, title = shape.title ? cell(shape.title, row) : null;
      return <li key={id} className="ui-card" data-row-key={id} data-selected={selectedId === id || undefined} data-clickable={href || onRowClick ? true : undefined} onPointerDown={onRowIntent && (() => onRowIntent(row))} onFocus={onRowIntent || onRowFocus ? () => { onRowIntent?.(row); onRowFocus?.(row); } : undefined}>
        <div className="ui-card__main">
          <div className="ui-card__head"><span className="ui-card__title">{href ? <Link className="ui-row-link ui-card__link" to={href}>{title}</Link> : onRowClick ? <button type="button" className="ui-row-link ui-card__link" onClick={() => onRowClick(row)}>{title}</button> : title}</span>{shape.aside.map(column => <span key={column.key} className="ui-card__aside">{cell(column, row)}</span>)}</div>
          {shape.lines.map((segments, line) => <div key={line} className="ui-card__line">{segments.map(({ column, labelled }) => <span key={column.key} className="ui-card__segment">{labelled && cardLabel(column.label)}{cell(column, row)}</span>)}</div>)}
        </div>
        {shape.end.length > 0 && <div className="ui-card__end">{shape.end.map(column => <Fragment key={column.key}>{cell(column, row)}</Fragment>)}</div>}
      </li>;
    })}</ul>}
    {!loading && rows.length > 0 && rows.length < minRows && <div aria-hidden="true" style={{ height: (minRows - rows.length) * height }} />}
    {!loading && rows.length === 0 && <div className="ui-table-empty" style={{ minHeight: minRows * height }}>{empty ?? <EmptyState title="No results" />}</div>}
  </div>;
}
// `tableRef`: a list that fits its page to the window (lib/pagination.ts, useAdaptivePageSize) measures its skeleton the
// same way, so the skeleton has the rows the list will have.
export function TableSkeleton({ columns, rows = 5, pagination = false, className, tableRef }: { columns: SkeletonColumn[]; rows?: number; pagination?: boolean; className?: string; tableRef?: DataTableProps<unknown>['tableRef'] }) {
  return <><DataTable className={className} tableRef={tableRef} columns={columns.map(column => ({ ...column, render: () => null }))} rows={[]} rowKey={() => ''} loading skeletonRows={rows} />{pagination && <PaginationSkeleton />}</>;
}
// Cursor lists don't know their total: they show the page and its arrows.
export function Pagination({ page, pageSize, total, nextCursor, onPageChange }: { page: number; pageSize: number; total?: number; nextCursor?: string | null; onPageChange: (page: number) => void; count?: number }) {
  if (total === undefined && page <= 1 && !nextCursor) return null;
  if (total === undefined) {
    return <nav className="ui-pagination" aria-label="Pagination"><div className="cluster"><IconButton variant="secondary" label="Previous page" disabled={page <= 1} onClick={() => onPageChange(page - 1)}><Icon icon={ChevronLeft} size="sm" /></IconButton><span aria-live="polite">Page {page.toLocaleString()}</span><IconButton variant="secondary" label="Next page" disabled={!nextCursor} onClick={() => onPageChange(page + 1)}><Icon icon={ChevronRight} size="sm" /></IconButton></div></nav>;
  }
  return <NumberedPagination page={page} pageSize={pageSize} total={total} onPageChange={onPageChange} />
}
function NumberedPagination({ page, pageSize, total, onPageChange }: { page: number; pageSize: number; total: number; onPageChange: (page: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  const validPage = Math.min(pages, Math.max(1, page));
  useEffect(() => { if (page !== validPage) onPageChange(validPage); }, [page, validPage, onPageChange]);
  if (page !== validPage) return <nav className="ui-pagination" aria-label="Pagination"><span className="muted" role="status">Updating page…</span></nav>;
  if (pages === 1) return null;
  return <nav className="ui-pagination" aria-label="Pagination"><span className="muted">{total === 0 ? '0 results' : `${((page - 1) * pageSize + 1).toLocaleString()}–${Math.min(page * pageSize, total).toLocaleString()} of ${total.toLocaleString()}`}</span><div className="cluster"><IconButton variant="secondary" label="Previous page" disabled={page <= 1} onClick={() => onPageChange(page - 1)}><Icon icon={ChevronLeft} size="sm" /></IconButton><span aria-live="polite">{page} / {pages}</span><IconButton variant="secondary" label="Next page" disabled={page >= pages} onClick={() => onPageChange(page + 1)}><Icon icon={ChevronRight} size="sm" /></IconButton></div></nav>;
}
// The back arrow returns to where you came from, like the browser's Back, when you got here inside the dashboard: the
// previous page comes back with its tab, filters and scroll. Opened directly (a pasted or new-tab link), it goes up to
// backTo instead. It is a real link to backTo either way, so it still opens in a new tab.
export function BackLink({ to }: { to: string }) {
  const navigate = useNavigate(), location = useLocation()
  return <Link className="ui-button ui-button--secondary ui-icon-button" to={to} aria-label="Go back" onClick={event => {
    if (location.key === 'default' || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    event.preventDefault(); navigate(-1)
  }}><Icon icon={ArrowLeft} size="md" /></Link>
}
// `subtitle`: one line of facts under the title (an email's sender and date), aligned with the title's text. `eyebrow`: a
// small muted type label over the title (a detail page's kind: "Sent email"); `leading`: a mark between the back button
// and the title (DetailHeader's icon square).
export type PageHeaderProps = { title: ReactNode; actions?: ReactNode; backTo?: string; subtitle?: ReactNode; eyebrow?: ReactNode; leading?: ReactNode; className?: string };
export function PageHeader({ title, actions, backTo, subtitle, eyebrow, leading, className }: PageHeaderProps) {
  return <header data-component="PageHeader" className={cx('ui-page-header', eyebrow != null && 'ui-page-header--eyebrow', className)}><div className="cluster">{backTo && <BackLink to={backTo} />}{leading}{subtitle || eyebrow != null ? <div className="ui-page-header__text">{eyebrow != null && <span className="ui-page-header__eyebrow">{eyebrow}</span>}<h1>{title}</h1>{subtitle}</div> : <h1>{title}</h1>}</div>{actions && <div className="cluster">{actions}</div>}</header>;
}
// Detail that opens from its heading (a native details element): the summary stays in view, the rest is one click away.
export function Disclosure({ title, headingAs: Heading = 'h3', hint, id, defaultOpen, className, children }: { title: ReactNode; headingAs?: 'h2' | 'h3' | 'h4'; hint?: ReactNode; id?: string; defaultOpen?: boolean; className?: string; children: ReactNode }) {
  return <details data-component="Disclosure" id={id} open={defaultOpen || undefined} className={cx('ui-disclosure', className)}><summary><Heading>{title}</Heading>{hint && <span className="ui-disclosure__hint muted">{hint}</span>}<Icon icon={ChevronRight} size="sm" /></summary><div className="ui-disclosure__body">{children}</div></details>;
}
export function SectionHeader({ title, actions }: { title: ReactNode; actions?: ReactNode }) {
  return <div data-component="SectionHeader" className="ui-section-header"><h2>{title}</h2>{actions && <div className="cluster">{actions}</div>}</div>;
}
export function statusTone(status: string): Tone {
  const value = status.trim().toLowerCase().replaceAll(' ', '_');
  if (['delivered', 'sent', 'done', 'active', 'verified', 'enabled', 'subscribed', 'published', 'healthy', 'connected', 'completed', 'success', 'production'].includes(value)) return 'success';
  if (['pending', 'preparing', 'scheduled', 'sending', 'paused', 'queued', 'warning', 'verifying', 'bounced', 'deferred', 'delayed', 'delivery_delayed', 'sandbox', 'probation', 'issue', 'attention'].includes(value)) return 'warning';
  if (['failed', 'complaint', 'complained', 'error', 'rejected', 'rendering_failed', 'suppressed', 'shutdown'].includes(value)) return 'danger';
  return 'neutral';
}
/** A tone's 6 px dot on its own, for a status whose words are laid out around it (a delivery step, a check); its tone comes
 *  from the nearest ui-tone class unless `tone` sets one. StatusBadge and StatusDot put a word beside it. */
export function Dot({ tone, className }: { tone?: Tone; className?: string }) {
  return <span className={cx('ui-status__dot', tone && `ui-tone--${tone}`, className)} aria-hidden="true" />;
}
// A status reads whole, its label wrapping beside its dot. In a table row or a phone's card line, which keep one line,
// a label narrower than its cell ends in an ellipsis and the badge says the whole of it on hover.
export function StatusBadge({ status, tone = statusTone(status) }: { status: string; tone?: Tone }) {
  const text = formatLabel(status);
  return <span data-component="StatusBadge" className={cx('ui-status', `ui-tone--${tone}`)} onPointerEnter={event => { const label = event.currentTarget.lastElementChild; event.currentTarget.title = label && label.scrollWidth > label.clientWidth ? text : ''; }}><Dot /><span className="ui-status__label">{text}</span></span>;
}
// A status as one quiet line of a table cell: the tone's dot, the value itself (a host, say) and an optional muted note.
// The note gives way first when the cell is narrow; `title` carries the whole text for whatever is clipped.
export function StatusDot({ tone, children, note, title, muted = false }: { tone: Tone; children: ReactNode; note?: ReactNode; title?: string; muted?: boolean }) {
  return <span className={cx('ui-status-dot', `ui-tone--${tone}`, muted && 'ui-status-dot--muted')} title={title}><Dot /><span className="ui-status-dot__value">{children}</span>{note && <span className="ui-status-dot__note">{note}</span>}</span>;
}
// `timer`: a notice that dismisses itself shows the time it has left as a thin bar that empties (paused while `paused`).
export function Alert({ tone = 'neutral', title, children, onDismiss, timer, ...rest }: { tone?: Tone; title?: ReactNode; children: ReactNode; onDismiss?: () => void; timer?: { duration: number; paused: boolean } } & Omit<HTMLAttributes<HTMLDivElement>, 'title' | 'children'>) {
  // A cut that leaves only a title (a permission error that is not an ApiError) renders no empty body line.
  const body = children !== null && children !== undefined && children !== false && children !== ''
  return <div data-component="Alert" {...rest} className={cx('ui-alert', `ui-tone--${tone}`)} role={tone === 'danger' ? 'alert' : 'status'}><div>{title && <div className="ui-alert__title">{title}</div>}{body && <div>{children}</div>}</div>{onDismiss && <IconButton label="Dismiss notification" onClick={onDismiss}><Icon icon={X} size="md" /></IconButton>}{timer && <span className="ui-alert__timer" aria-hidden="true" style={{ animationDuration: `${timer.duration}ms`, animationPlayState: timer.paused ? 'paused' : 'running' }} />}</div>;
}
/** `icon`: an optional static 16px mark over the title, muted. One action at most. */
export function EmptyState({ title, description, action, icon, headingAs: Heading = 'h3' }: { title: string; description?: string; action?: ReactNode; icon?: LucideIcon; headingAs?: 'h1' | 'h3' }) {
  return <div data-component="EmptyState" className="ui-empty-state">{icon && <Icon icon={icon} size="md" tone="muted" className="ui-empty-state__icon" />}<Heading>{title}</Heading>{description && <p className="muted">{description}</p>}{action && <div className="ui-empty-state__action">{action}</div>}</div>;
}
// An API error's message is plain language; its `reference` (code and request ID) follows as secondary detail for support.
export function ErrorText({ error, fallback = tryAgain }: { error: unknown; fallback?: string }) {
  if (error instanceof ApiError) return <><span>{error.message}</span><span className="ui-error-reference">{error.reference}</span></>;
  return <>{errorText(error, fallback)}</>;
}
/** A failed save or action, under its form. */
export function MutationError({ error }: { error: unknown }) {
  return error ? <Alert tone="danger"><ErrorText error={error} /></Alert> : null;
}
/** What the API said about one field of a failed save. */
export const fieldError = (error: unknown, field: string) => error instanceof ApiError ? error.fields[field] : undefined;
// A role that can't open something isn't a failure: a calm note with who can, and no retry that would fail again.
const permissionError = (error: unknown) => error instanceof Error && 'code' in error && permissionCodes.has(String(error.code));
// Something that isn't there stays missing however often it is asked for: no retry beside it.
const notFound = (error: unknown) => error instanceof Error && (('status' in error && error.status === 404) || ('code' in error && /not_found/i.test(String(error.code))));
export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  // Too broad a read fails the same way again: one calm line asks for narrower filters, with no retry.
  if (error instanceof ApiError && error.code === tooBroadCode) return <div className="ui-error-state"><Alert tone="neutral"><span>{error.message}</span></Alert></div>;
  if (permissionError(error)) return <div className="ui-error-state"><Alert tone="neutral" title="Owners and admins only">{error instanceof ApiError ? error.message : null}</Alert></div>;
  return <div className="ui-error-state"><Alert tone="danger" title="Couldn’t load this content"><ErrorText error={error} />{onRetry && !notFound(error) && <div className="ui-error-state__retry"><Button onClick={onRetry}>Try again</Button></div>}</Alert></div>;
}
type ToastTone = 'success' | 'error' | 'info';
/** `action`: one button on the toast (Undo), which dismisses it; `duration` in ms, 6 s by default. */
type ToastOptions = { action?: { label: string; onSelect: () => void }; duration?: number };
type ToastFn = (message: string, tone?: ToastTone, options?: ToastOptions) => void;
const ToastContext = createContext<ToastFn | null>(null);
const KEPT_TOASTS = 'nightmail.kept-toasts';
const TOAST_MS = 6000;
// A toast stays 6 s (or its own duration), and the time stops while a pointer rests on it or focus is inside it.
function Toast({ id, tone, message, dismiss, action, duration = TOAST_MS }: { id: number; tone: ToastTone; message: string; dismiss: (id: number) => void } & ToastOptions) {
  const [paused, setPaused] = useState(false);
  const onDismiss = useCallback(() => dismiss(id), [dismiss, id]);
  const left = useRef(duration);
  useEffect(() => {
    if (paused) return;
    const started = Date.now(), timer = setTimeout(onDismiss, left.current);
    return () => { clearTimeout(timer); left.current -= Date.now() - started; };
  }, [paused, onDismiss]);
  return <Alert tone={tone === 'error' ? 'danger' : tone} onDismiss={onDismiss} timer={{ duration, paused }} onPointerEnter={() => setPaused(true)} onPointerLeave={() => setPaused(false)} onFocus={() => setPaused(true)} onBlur={() => setPaused(false)}>
    {action ? <span className="ui-toast__body"><span>{message}</span><Button size="sm" className="ui-toast__action" onClick={() => { onDismiss(); action.onSelect(); }}>{action.label}</Button></span> : message}
  </Alert>;
}
export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<({ id: number; message: string; tone: ToastTone } & ToastOptions)[]>([]);
  const sequence = useRef(0);
  const dismiss = useCallback((id: number) => setToasts(current => current.filter(toast => toast.id !== id)), []);
  const toast = useCallback<ToastFn>((message, tone = 'info', options = {}) => { const id = ++sequence.current; setToasts(current => [...current.slice(-3), { id, message, tone, ...options }]); }, []);
  // A reload for a new build (lib/preloadable.ts) keeps what was just confirmed, such as "Joined <workspace>".
  const shown = useRef(toasts); shown.current = toasts;
  useEffect(() => {
    const kept = readStorage(KEPT_TOASTS, 'session'); removeStorage(KEPT_TOASTS, 'session');
    if (kept) try { for (const { message, tone } of JSON.parse(kept) as { message: string; tone: ToastTone }[]) toast(message, tone); } catch { /* Nothing to restore. */ }
    // A toast's action belongs to this page: one with an action (Undo) isn't kept.
    const keep = () => { writeStorage(KEPT_TOASTS, JSON.stringify(shown.current.filter(item => !item.action).map(({ message, tone }) => ({ message, tone }))), 'session'); };
    const clear = () => setToasts([]);
    window.addEventListener('nightmail:reloading', keep);
    window.addEventListener('nightmail:scope-changed', clear);
    return () => { window.removeEventListener('nightmail:reloading', keep); window.removeEventListener('nightmail:scope-changed', clear); };
  }, [toast]);
  return <ToastContext.Provider value={toast}>{children}<div className="ui-toasts" role="region" aria-label="Notifications">{toasts.map(item => <Toast key={item.id} id={item.id} tone={item.tone} message={item.message} action={item.action} duration={item.duration} dismiss={dismiss} />)}</div></ToastContext.Provider>;
}
/** Drops toasts emitted by an unmounted account/workspace scope (late catch blocks or unmount blur handlers). */
export function ToastScope({ allow, children }: { allow: () => boolean; children: ReactNode }) {
  const parent = useToast();
  const scoped = useCallback<ToastFn>((message, tone, options) => { if (allow()) parent(message, tone, options); }, [allow, parent]);
  return <ToastContext.Provider value={scoped}>{children}</ToastContext.Provider>;
}
export function useToast(): ToastFn {
  const toast = useContext(ToastContext);
  if (!toast) throw new Error('useToast must be used inside ToastProvider');
  return toast;
}
/** A secret shown in full (a key, signing secret or link that grants access): marked so UI notes never capture it. */
export function SecretCode({ children, className }: { children: ReactNode; className?: string }) {
  return <code data-sensitive className={className}>{children}</code>;
}
/** A secret shown once (an API key, a signing secret), with its copy button. Sensitive as a whole: the secret, and any
 * example built from it (children), never reach a UI note. */
export function SecretDialog({ secret, title, onClose, children, description = 'Shown once. Copy it now.' }: { secret: string | null; title: string; onClose: () => void; children?: ReactNode; description?: string }) {
  return <Dialog sensitive dismissible={false} open={secret !== null} onOpenChange={open => { if (!open) onClose(); }} title={title} description={description} footer={<Button variant="primary" onClick={onClose}>Done</Button>}>
    <div className="ui-secret"><SecretCode>{secret}</SecretCode>{secret && <CopyButton value={secret} label="Copy secret" />}</div>
    {children}
  </Dialog>;
}
/**
 * Copies text to the clipboard, for every copy control. `copied` holds for 1.8 s after a copy, for a button's check;
 * `done`, when given, is toasted instead, for a copy from a menu or action sheet. A failure says so in a toast.
 */
/** Text made after the click (a prompt with a fresh setup token). Safari keeps the click's permission to write only for a
 *  ClipboardItem whose text is still a promise; elsewhere, or where that is refused, the text is written once it's made. */
async function writeLater(make: () => Promise<string>) {
  const text = make();
  if (typeof ClipboardItem !== 'undefined' && navigator.clipboard.write) {
    try { await navigator.clipboard.write([new ClipboardItem({ 'text/plain': text.then(value => new Blob([value], { type: 'text/plain' })) })]); return; }
    catch { /* Written below, once the text is ready. */ }
  }
  await navigator.clipboard.writeText(await text);
}
export function useCopy() {
  const toast = useContext(ToastContext);
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = useCallback(async (value: string | (() => Promise<string>), done?: string) => {
    try { await (typeof value === 'string' ? navigator.clipboard.writeText(value) : writeLater(value)); } catch { setFailed(true); toast?.('Couldn’t copy to clipboard.', 'error'); return false; }
    if (done) toast?.(done, 'success');
    setCopied(true); setFailed(false);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 1800);
    return true;
  }, [toast]);
  return { copy, copied, failed };
}
/**
 * The one copy control. `value`: the text, or a function that makes it when clicked (a prompt with a fresh setup token).
 * `label` names it. Every look says Copied for 1.8 s in the same place, so nothing moves, and tells a screen reader.
 * - `icon` (default): a quiet icon button whose glyph turns to a check.
 * - `button`: a labelled button (`variant`, `size`) whose icon morphs to a check and whose label rolls Copy → Copied, or
 *   says `text` ("Copy agent prompt") and then Copied in one cell. `compact`: its icon alone. Styles: ui.css, Copy.
 * - `inline`: a bare word in running text (`className` sets it), saying `text` (or `label`) and then Copied in one cell.
 */
export type CopyButtonProps = { value: string | (() => Promise<string>); label?: string; look?: 'icon' | 'button' | 'compact' | 'inline'; text?: string; variant?: Exclude<ButtonVariant, 'danger'>; size?: ButtonSize; className?: string };
export function CopyButton({ value, label = 'Copy', look = 'icon', text, variant, size, className }: CopyButtonProps) {
  const { copy, copied, failed } = useCopy();
  const onClick = () => void copy(value);
  const status = <span className="sr-only" role="status">{copied ? 'Copied to clipboard' : failed ? 'Couldn’t copy to clipboard' : ''}</span>;
  if (look === 'icon') return <span className={cx('cluster', className)}><IconButton label={copied ? 'Copied' : label} onClick={onClick}><Icon icon={copied ? Check : Copy} size="sm" /></IconButton>{status}</span>;
  if (look === 'inline') return <><button type="button" className={className} data-copied={copied || undefined} onClick={onClick}><span>{text ?? label}</span><span aria-hidden="true">Copied</span></button>{status}</>;
  return <>
    <button type="button" className={buttonClass(variant, size, cx('copy-action', look === 'compact' && 'copy-action--compact', className))} data-copied={copied || undefined} aria-label={label} title={label} onClick={onClick}>
      <span className="copy-action__icon" aria-hidden="true"><Copy size={14} /><Check size={14} strokeWidth={2.5} /></span>
      {look === 'button' && (text ? <span className="copy-action__text copy-action__swap" aria-hidden="true"><span>{text}</span><span>Copied</span></span>
        : <span className="copy-action__text" aria-hidden="true">Cop<span className="copy-action__roll"><span>y</span><span>ied</span></span></span>)}
    </button>
    {status}
  </>;
}
/**
 * Code to copy: a <pre> with its CopyButton right after it (the docs' painted pages pair them so: docs/prerender.tsx,
 * copies). `label` names the code; the button says Copy `label` and forgets Copied when the code changes.
 * - `beside` (default, the docs' examples): the button right of the code, which wraps. Styles: docs.css, .docs-quickstart-code.
 * - `corner` (setup commands and configs): the button over the code's top-right corner. The code keeps its lines and
 *   scrolls sideways, or wraps on a phone (`wrap="phone"`) or at every width (`wrap="always"`). Styles: developer.css,
 *   .developer-snippet.
 */
export function CodeBlock({ code, label, look = 'beside', wrap }: { code: string; label: string; look?: 'beside' | 'corner'; wrap?: 'phone' | 'always' }) {
  const corner = look === 'corner';
  return <div className={corner ? 'developer-snippet' : 'docs-quickstart-code'}>
    <pre className={corner ? cx('developer-code', wrap === 'phone' && 'developer-code--wrap', wrap === 'always' && 'developer-code--wrap-always') : 'docs-code'} tabIndex={0} aria-label={label}><code>{code}</code></pre>
    <CopyButton key={code} value={code} label={`Copy ${label}`} look="compact" variant="ghost" size="sm" className={cx('developer-copy-icon', corner && 'developer-snippet__copy')} />
  </div>;
}
/** An HTTP method (get, post, patch, put, delete) as an uppercase mono chip whose ink says which. Styles: docs.css, [data-method]. */
export function MethodBadge({ method }: { method: string }) {
  return <span data-method={method}>{method}</span>;
}
