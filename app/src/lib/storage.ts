// Browser storage that never throws: private windows, blocked cookies and build-time rendering (no window) make every
// read come back empty and every write report false, so a setting simply isn't remembered.
export type StorageArea = 'local' | 'session'
const area = (kind: StorageArea) => kind === 'session' ? sessionStorage : localStorage

export function readStorage(key: string, kind: StorageArea = 'local'): string | null {
  try { return area(kind).getItem(key) } catch { return null }
}
/** Stores `value`, or removes the key for null. False when storage refused it. */
export function writeStorage(key: string, value: string | null, kind: StorageArea = 'local'): boolean {
  try {
    if (value === null) area(kind).removeItem(key)
    else area(kind).setItem(key, value)
    return true
  } catch { return false }
}
export const removeStorage = (key: string, kind: StorageArea = 'local') => writeStorage(key, null, kind)
