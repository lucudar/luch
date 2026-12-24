import { test } from 'node:test';
import assert from 'node:assert/strict';
import { totals, lastDays, dayLabel } from '../src/lib/usage.ts';

const days = [
  { day: '2026-11-20', up: 1, down: 9 }, // older than 30 days
  { day: '2026-12-18', up: 10, down: 90 },
  { day: '2026-12-23', up: 5, down: 45 },
  { day: '2026-12-24', up: 2, down: 18 },
];
test('totals for today, 7 and 30 days', () => {
  assert.deepEqual(totals(days, '2026-12-24'), { today: 20, week: 170, month: 170, max: 100 });
});
test('chart has a bar for every day, gaps are zero', () => {
  const l = lastDays(days, 7, '2026-12-24');
  assert.equal(l.length, 7);
  assert.equal(l[0].day, '2026-12-18');
  assert.equal(l[6].day, '2026-12-24');
  assert.equal(l[3].down, 0);
});
test('day label', () => { assert.equal(dayLabel('2026-12-24'), '24.12, чт'); });
