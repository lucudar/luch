import { test } from 'node:test';
import assert from 'node:assert/strict';
import { plural, bytes, speed, ago, expiry, stepIndex, protoLine, kbps } from '../src/lib/format.ts';

test('plural', () => {
  assert.equal(plural(1, 'день', 'дня', 'дней'), 'день');
  assert.equal(plural(3, 'день', 'дня', 'дней'), 'дня');
  assert.equal(plural(11, 'день', 'дня', 'дней'), 'дней');
  assert.equal(plural(21, 'день', 'дня', 'дней'), 'день');
  assert.equal(plural(25, 'день', 'дня', 'дней'), 'дней');
});
test('bytes', () => {
  assert.equal(bytes(0), '0 Б');
  assert.equal(bytes(1536), '1,5 КБ');
  assert.equal(bytes(100 * 1024 ** 3), '100 ГБ');
});
test('speed and kbps', () => {
  assert.equal(speed(2_640_000), '21 Мбит/с');
  assert.equal(speed(1000), '8 Кбит/с');
  assert.equal(kbps(1900), '1,9 Мбит/с');
  assert.equal(kbps(0), '');
});
test('ago and expiry', () => {
  assert.equal(ago(0), 'никогда');
  assert.equal(ago(1000 - 3 * 3600, 1000), '3 часа назад');
  assert.equal(expiry(1000 + 12 * 86400, 1000).text, 'осталось 12 дней');
  assert.equal(expiry(1000 + 86400, 1000).text, 'остался 1 день');
  assert.equal(expiry(1000 + 86400, 1000).soon, true);
  assert.equal(expiry(500, 1000).over, true);
  assert.equal(expiry(0).text, 'бессрочно');
});
test('steps and labels', () => {
  assert.equal(stepIndex('core'), 2);
  assert.equal(stepIndex('что-то своё'), -1);
  assert.equal(protoLine({ protocol: 'vless', transport: 'xhttp', security: 'reality' }), 'VLESS · XHTTP · Reality');
  assert.equal(protoLine({ protocol: 'hysteria2', transport: 'udp', security: 'tls' }), 'Hysteria 2 · TLS');
  assert.equal(protoLine({ protocol: 'hysteria', transport: 'udp', security: 'tls', core: 'singbox' }), 'Hysteria · TLS · sing-box');
});
import { plain } from '../src/lib/format.ts';
test('plain drops the long dash', () => {
  assert.equal(plain('Трафик замер после 16 КБ — похоже на блокировку'), 'Трафик замер после 16 КБ: похоже на блокировку');
  assert.equal(plain(undefined), '');
});

test('splitLogLine: engine lines fill the time and source columns', async () => {
  const { splitLogLine } = await import('../src/lib/format.ts');
  const now = new Date(2026, 11, 24, 10, 0, 0);
  const p = splitLogLine('09:59:58 [подписка] Лаборатория: 3 серверов', now)!;
  assert.equal(p.source, 'подписка');
  assert.equal(p.text, 'Лаборатория: 3 серверов');
  assert.equal(p.at, Math.floor(new Date(2026, 11, 24, 9, 59, 58).getTime() / 1000));
  assert.equal(splitLogLine('23:59:59 [app] x', now)!.at, Math.floor(new Date(2026, 11, 23, 23, 59, 59).getTime() / 1000));
  assert.equal(splitLogLine('просто текст', now), null);
});
