import { test } from 'node:test';
import assert from 'node:assert/strict';
// guessLevel is re-implemented check: keep in sync with store.svelte.ts (runes file is not importable in node)
import { readFileSync } from 'node:fs';
const src = readFileSync(new URL('../src/lib/store.svelte.ts', import.meta.url), 'utf8');
const body = /export function guessLevel[\s\S]*?\n}\n/.exec(src)![0].replace('export ', '').replace(/\(t: string\): LogLine\['level'\]/, '(t)');
const guessLevel = new Function(`${body}; return guessLevel;`)() as (t: string) => string;

test('xray deprecated notes are warnings, not errors', () => {
  assert.equal(guessLevel('[xray] 2026/12/23 [Warning] common/errors: This feature "blackhole" outbound is deprecated'), 'warn');
  assert.equal(guessLevel('[geo] базы не скачались: geoip.dat: timeout'), 'error');
  assert.equal(guessLevel('[app] перезапуск не удался: Xray не принял конфиг'), 'error');
  assert.equal(guessLevel('[app] подключено через Германия'), 'info');
});
