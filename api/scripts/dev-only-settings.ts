// check-premerge: the dev Worker entry point and its lab setting belong to the top-level dev stage only.
import ts from 'typescript';
import { settingNames } from '../src/brand.js';

export const devOnlySettings: readonly string[] = settingNames('DEV_CLAIM_SUFFIX');
export const devEntry = 'src/worker.dev.ts';

/** Report the misplaced keys/entry point, including nested envs and named bindings. A parse error fails closed. */
export function devOnlySettingsIn(name: string, text: string): string[] | null {
  const dev = name === 'wrangler.dev.jsonc';
  if (name.endsWith('.toml')) return [...devOnlySettings, 'worker.dev.ts'].filter(key => text.includes(key));
  const parsed = ts.parseConfigFileTextToJson(name, text);
  if (parsed.error) return null;
  const config = parsed.config;
  const found = new Set<string>();
  function visit(obj: unknown) {
    if (!obj || typeof obj !== 'object') return;
    for (const [key, value] of Object.entries(obj)) {
      if (devOnlySettings.includes(key) && !(dev && obj === config.vars)) found.add(key);
      if (typeof value === 'string') {
        if (devOnlySettings.includes(value)) found.add(value);
        if (value.endsWith('worker.dev.ts') && !(dev && obj === config && key === 'main' && value === devEntry)) found.add(devEntry);
      } else visit(value);
    }
  }
  visit(config);
  return [...found];
}
