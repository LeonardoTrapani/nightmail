// Words shared by the flows pages.
/** A table's word for a key the API or a draft wrote: only the table's own, never what every object has (constructor). */
export const own = <T,>(table: Record<string, T>, key: string): T | undefined => Object.hasOwn(table, key) ? table[key] : undefined
/** P2D as "2 days", PT6H as "6 hours", PT30M as "30 minutes". */
export function waitText(duration: string | undefined) {
  const match = /^P(?:(\d+)D|T(\d+)([HM]))$/.exec(duration ?? '')
  if (!match) return 'Wait'
  const [n, unit] = match[1] ? [Number(match[1]), 'day'] : [Number(match[2]), match[3] === 'H' ? 'hour' : 'minute']
  return `${n} ${unit}${n === 1 ? '' : 's'}`
}
