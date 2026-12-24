// Performance on mock with a big subscription (?many=N): CPU slowed down 4x like a weak laptop.
// Usage: preview of build:mock on :4173, then  node scripts/perf.mjs [N]  -> JSON with timings.
// Metrics: render of Servers, "Проверить все" with N probe events, 20 status events per second,
// scrolling the list. Durations come from Chrome's Performance domain (script, layout, style).
import { chromium } from 'playwright';
const base = process.env.BASE || 'http://localhost:4173/';
const N = +(process.argv[2] || 600);
const b = await chromium.launch();
const ctx = await b.newContext({ viewport: { width: 944, height: 600 } });
const p = await ctx.newPage();
const cdp = await ctx.newCDPSession(p);
await cdp.send('Performance.enable');
await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 });
const metrics = async () => Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]));
const delta = (a, z) => ({
  task: Math.round((z.TaskDuration - a.TaskDuration) * 1000),
  script: Math.round((z.ScriptDuration - a.ScriptDuration) * 1000),
  layout: Math.round((z.LayoutDuration - a.LayoutDuration) * 1000),
  style: Math.round((z.RecalcStyleDuration - a.RecalcStyleDuration) * 1000),
});
const observe = () => p.evaluate(() => {
  window.__lt = []; window.__frames = 0;
  new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__lt.push(e.duration); }).observe({ type: 'longtask', buffered: false });
  const f = () => { window.__frames++; requestAnimationFrame(f); }; requestAnimationFrame(f);
});
const lt = () => p.evaluate(() => ({ longTasks: window.__lt.length, longestMs: Math.round(Math.max(0, ...window.__lt)), frames: window.__frames }));
const clickNav = (label) => p.evaluate((label) => [...document.querySelectorAll('nav button')].find((x) => x.textContent.includes(label)).click(), label);
const out = { N };

// A. open Servers with N servers
await p.goto(`${base}?mock=on&many=${N}&still&nolabel`);
await p.waitForSelector('nav');
await p.waitForTimeout(800);
let m0 = await metrics();
out.renderServersMs = Math.round(await p.evaluate(async () => {
  const t = performance.now();
  [...document.querySelectorAll('nav button')].find((x) => x.textContent.includes('Серверы')).click();
  await new Promise((r) => { const ck = () => (document.querySelectorAll('.list li').length > 50 ? requestAnimationFrame(() => requestAnimationFrame(r)) : setTimeout(ck, 0)); ck(); });
  return performance.now() - t;
}));
out.renderServers = delta(m0, await metrics());
out.domNodes = await p.evaluate(() => document.querySelectorAll('*').length);

// B. "Проверить все": N probe events
await observe();
m0 = await metrics();
const t0 = Date.now();
await p.getByText('Проверить все').click();
await p.waitForFunction(() => !/Проверяем/.test(document.body.innerText), null, { timeout: 120000, polling: 200 });
out.probeAllWallMs = Date.now() - t0;
out.probeAll = { ...delta(m0, await metrics()), ...(await lt()) };

// C. scroll the list for 3 s
await observe();
m0 = await metrics();
await p.evaluate(async () => {
  const el = [...document.querySelectorAll('.page, .scroll')].find((x) => x.scrollHeight > x.clientHeight);
  const end = performance.now() + 3000;
  await new Promise((r) => { const f = () => { el.scrollTop += 60; if (el.scrollTop + el.clientHeight >= el.scrollHeight) el.scrollTop = 0; performance.now() < end ? requestAnimationFrame(f) : r(); }; requestAnimationFrame(f); });
});
out.scroll3s = { ...delta(m0, await metrics()), ...(await lt()) };
out.scroll3s.fps = Math.round(out.scroll3s.frames / 3);

// D. 20 status events per second for 5 s, on Home and on Servers
for (const page of ['home', 'servers']) {
  await p.goto(`${base}?mock=on&many=${N}&fast&nolabel&page=${page}`);
  await p.waitForSelector('nav');
  await p.waitForTimeout(800);
  await observe();
  m0 = await metrics();
  await p.waitForTimeout(5000);
  out[`status20hz_${page}_5s`] = { ...delta(m0, await metrics()), ...(await lt()) };
}
console.log(JSON.stringify(out, null, 1));
await b.close();
