/** Joins the class names that are set, skipping false, null and undefined: cx('ui-button', primary && 'ui-button--primary'). */
export const cx = (...values: (string | false | null | undefined)[]) => values.filter(Boolean).join(' ');
