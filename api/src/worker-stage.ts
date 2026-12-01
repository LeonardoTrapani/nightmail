// Only the dev Worker's entry module imports this initializer. All other bundles, including Node, start with it off.
export let isDevWorker = false;
export function markDevWorker() { isDevWorker = true; }
