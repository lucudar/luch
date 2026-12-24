import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSiteRule, addRule, siteSummary } from '../src/lib/sites.ts';

test('site rule: what people paste', () => {
  assert.deepEqual(parseSiteRule('https://www.YouTube.com/watch?v=1'), { value: 'youtube.com', kind: 'domain' });
  assert.deepEqual(parseSiteRule('chatgpt.com:443'), { value: 'chatgpt.com', kind: 'domain' });
  assert.deepEqual(parseSiteRule('*.example.org'), { value: 'example.org', kind: 'domain' });
  assert.deepEqual(parseSiteRule('госуслуги.рф'), { value: 'госуслуги.рф', kind: 'domain' });
  assert.deepEqual(parseSiteRule('1.2.3.4'), { value: '1.2.3.4', kind: 'ip' });
  assert.deepEqual(parseSiteRule('10.0.0.0/8'), { value: '10.0.0.0/8', kind: 'cidr' });
  assert.deepEqual(parseSiteRule('2001:db8::/32'), { value: '2001:db8::/32', kind: 'cidr' });
  assert.ok('error' in parseSiteRule(''));
  assert.ok('error' in parseSiteRule('просто текст'));
  assert.ok('error' in parseSiteRule('1.2.3.4/40'));
  assert.ok('error' in parseSiteRule('999.1.1.1'));
});
test('adding the same site again replaces the action', () => {
  const r = addRule([{ value: 'a.com', action: 'direct' }], 'a.com', 'proxy');
  assert.deepEqual(r, [{ value: 'a.com', action: 'proxy' }]);
});
test('site check summary', () => {
  const S = (name: string, state: any) => ({ name, host: '', state, ms: 0, reason: '' });
  assert.equal(siteSummary([S('YouTube', 'ok')]), 'Все сайты открываются');
  assert.equal(siteSummary([S('YouTube', 'ok'), S('X', 'slow')]), 'Все сайты открываются, часть медленно');
  assert.equal(siteSummary([S('YouTube', 'ok'), S('Discord', 'blocked'), S('X', 'down')]), 'Открываются 1 из 3');
  assert.equal(siteSummary([S('Discord', 'blocked'), S('X', 'down')]), 'Через этот сервер сайты не открываются');
  assert.equal(siteSummary([]), '');
});
