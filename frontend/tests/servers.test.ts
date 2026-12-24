import { test } from 'node:test';
import assert from 'node:assert/strict';
import { matches, passes, sortServers, countStates } from '../src/lib/servers.ts';

const S = (id: string, name: string, country = 'NL', o: object = {}) => ({ id, subID: 's', name, country, protocol: 'vless', transport: 'tcp', security: 'reality', address: '', port: 443, unsupported: '', ...o }) as any;
const list = [S('a', 'Амстердам'), S('b', 'Берлин', 'DE'), S('c', 'Токио', 'JP', { protocol: 'hysteria', core: 'singbox' }), S('d', 'Старый', 'BR', { unsupported: 'нет' })];
const probes: any = { a: { state: 'slow', kbps: 2000 }, b: { state: 'ok', kbps: 30000 }, c: { state: 'blocked', kbps: 0 } };

test('search: every word, any field', () => {
  assert.ok(matches(list[0], 'амст'));
  assert.ok(matches(list[1], 'de vless'));
  assert.ok(matches(list[2], 'sing-box'));
  assert.ok(!matches(list[1], 'de hysteria'));
  assert.ok(matches(list[1], '   '));
});
test('filters', () => {
  const fav = new Set(['c']);
  assert.deepEqual(list.filter((x) => passes(x, 'fav', probes, fav)).map((x) => x.id), ['c']);
  assert.deepEqual(list.filter((x) => passes(x, 'ok', probes, fav)).map((x) => x.id), ['a', 'b']);
  assert.deepEqual(list.filter((x) => passes(x, 'bad', probes, fav)).map((x) => x.id), ['c']);
  assert.deepEqual(countStates(list, probes), { ok: 2, bad: 1 });
});
test('sort: favourites first, unsupported last', () => {
  assert.deepEqual(sortServers(list, 'quality', probes, new Set()).map((x) => x.id), ['b', 'a', 'c', 'd']);
  assert.deepEqual(sortServers(list, 'quality', probes, new Set(['c'])).map((x) => x.id), ['c', 'b', 'a', 'd']);
  assert.deepEqual(sortServers(list, 'name', probes, new Set()).map((x) => x.id), ['a', 'b', 'c', 'd']);
  assert.deepEqual(sortServers(list, 'speed', probes, new Set()).map((x) => x.id), ['b', 'a', 'c', 'd']);
});
