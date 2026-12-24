// Traffic statistics from GetUsage(days). Pure: covered by tests/usage.test.ts.
import type { UsageDay } from './types';

export interface UsageTotals { today: number; week: number; month: number; max: number }

const total = (d: UsageDay) => (d.up || 0) + (d.down || 0);

/** Sums by local day key; `days` are oldest first as the engine returns them. Missing days count as 0. */
export function totals(days: UsageDay[], today = localDay(new Date())): UsageTotals {
  const byDay = new Map(days.map((d) => [d.day, total(d)]));
  const sumBack = (n: number) => {
    let s = 0;
    const t = new Date(`${today}T12:00:00`);
    for (let i = 0; i < n; i++) { const d = new Date(t); d.setDate(t.getDate() - i); s += byDay.get(localDay(d)) ?? 0; }
    return s;
  };
  return { today: byDay.get(today) ?? 0, week: sumBack(7), month: sumBack(30), max: Math.max(0, ...days.map(total)) };
}

export function localDay(d: Date): string {
  const p = (x: number) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/** Fills gaps so a chart always has `n` bars ending today. */
export function lastDays(days: UsageDay[], n: number, today = localDay(new Date())): UsageDay[] {
  const byDay = new Map(days.map((d) => [d.day, d]));
  const t = new Date(`${today}T12:00:00`);
  const out: UsageDay[] = [];
  for (let i = n - 1; i >= 0; i--) {
    const d = new Date(t); d.setDate(t.getDate() - i);
    const k = localDay(d);
    out.push(byDay.get(k) ?? { day: k, up: 0, down: 0 });
  }
  return out;
}

const WD = ['вс', 'пн', 'вт', 'ср', 'чт', 'пт', 'сб'];
export function dayLabel(day: string): string {
  const d = new Date(`${day}T12:00:00`);
  return `${d.getDate()}.${String(d.getMonth() + 1).padStart(2, '0')}, ${WD[d.getDay()]}`;
}
