import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

test('core provenance distinguishes our source build from externally verified binaries', () => {
  const page = readFileSync(new URL('../src/pages/Settings.svelte', import.meta.url), 'utf8');
  assert.match(page, /luch-core собран из исходников Luch, MPL-2\.0, без внешней подписи/);
  assert.match(page, /Подпись и контрольная сумма файлов Xray и sing-box проверяются/);
  assert.doesNotMatch(page, /их код в Луч не входит/);
});

