import { test } from 'node:test';
import assert from 'node:assert/strict';
import { advise } from '../src/lib/diagnose.ts';

const st = (step: string) => ({ state: 'error', serverID: '', since: 0, up: 0, down: 0, upTotal: 0, downTotal: 0, error: 'x', step }) as any;
const set = (o: object = {}) => ({ mode: 'tun', fragment: 'auto', ...o }) as any;

test('every step has a primary action', () => {
  for (const s of ['sub', 'server', 'core', 'net', 'check', 'unknown-step']) {
    const a = advise(st(s), set(), false);
    assert.ok(a.actions.some((x) => x.primary), s);
    assert.ok(a.title && a.hint, s);
  }
});
test('tun permission failure offers proxy mode', () => {
  assert.equal(advise(st('net'), set(), false).actions[0].id, 'useProxy');
  assert.notEqual(advise(st('net'), set({ mode: 'proxy' }), false).actions[0].id, 'useProxy');
});
test('fragment offered only when off', () => {
  assert.ok(advise(st('check'), set({ fragment: 'off' }), false).actions.some((a) => a.id === 'fragment'));
  assert.ok(!advise(st('check'), set(), false).actions.some((a) => a.id === 'fragment'));
});
test('support link only when the subscription has one', () => {
  assert.ok(advise(st('sub'), set(), true).actions.some((a) => a.id === 'support'));
  assert.ok(!advise(st('sub'), set(), false).actions.some((a) => a.id === 'support'));
});

test('tun failure: rights known decide the advice', () => {
  const no = advise(st('net'), set(), false, false);
  assert.equal(no.actions[0].id, 'restartAdmin');
  const yes = advise(st('net'), set(), false, true);
  assert.equal(yes.actions[0].id, 'retry');
  assert.ok(!/подтверд/i.test(yes.hint + yes.title), 'with rights, do not ask to confirm the Windows prompt');
  assert.ok(yes.actions.some((a) => a.id === 'useProxy'));
});
