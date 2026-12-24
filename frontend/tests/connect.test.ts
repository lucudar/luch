import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { connectToServer } from '../src/lib/connect.ts';
import type { Settings } from '../src/lib/types.ts';

test('one click on a server sends one Connect and no SaveSettings', async () => {
  const calls: string[] = [];
  const settings = { serverID: 'a', mode: 'tun' } as unknown as Settings;
  const r = connectToServer(settings, 'b', async (id) => { calls.push(`Connect(${id})`); });
  await r.result;
  assert.deepEqual(calls, ['Connect(b)']);
  assert.equal(r.settings?.serverID, 'b');
  assert.equal(settings.serverID, 'a', 'the old settings object is not mutated');
});

test('the server page connects through connectTo only', () => {
  const page = readFileSync(new URL('../src/pages/Servers.svelte', import.meta.url), 'utf8');
  const fn = /function connectTo\([^)]*\)\s*\{([^\n]*)\}/.exec(page);
  assert.ok(fn, 'connectTo found');
  assert.match(fn[1], /app\.connectTo\(/);
  assert.doesNotMatch(fn[1], /saveSettings|pick\(|app\.connect\(/);
  const store = readFileSync(new URL('../src/lib/store.svelte.ts', import.meta.url), 'utf8');
  const body = /\n  connectTo\(id: string\) \{([\s\S]*?)\n  \}/.exec(store);
  assert.ok(body, 'store.connectTo found');
  assert.doesNotMatch(body[1], /saveSettings|SaveSettings/);
  // Disconnect has its own busy flag: it is never held back by a connect in progress.
  assert.match(store, /disconnect\(\) \{ return this\.run\('disconnect'/);
});
