// Screenshots of every screen and state on mock data, light and dark, plus the narrow window.
// Usage: npm run build:mock && npx vite preview --outDir dist-mock --port 4173 & node scripts/shots.mjs [outDir]
// (the production build has no mock data at all). Settings are those of a fresh install
// (system proxy), only 07-home-error-tun switches the mock to TUN.
import { chromium } from 'playwright';
import { mkdirSync } from 'node:fs';

const out = process.argv[2] || 'shots';
const base = process.env.BASE || 'http://localhost:4173/';
const W = +(process.env.W || 1080), H = +(process.env.H || 720);
mkdirSync(out, { recursive: true });

const shots = [
  ['01-start-empty', 'mock=empty'],
  ['02-home-off', 'mock=off'],
  ['03-home-connecting', 'mock=connecting'],
  ['04-home-on', 'mock=on'],
  ['05-home-switching', 'mock=switching'],
  ['06-home-error-traffic', 'mock=error&step=check'],
  ['07-home-error-tun', 'mock=error&step=net&mode=tun'],
  ['07b-home-error-sub', 'mock=error&step=sub'],
  ['08-home-killswitch', 'mock=blocked'],
  ['08b-home-notice', 'mock=notice'],
  ['09-servers', 'mock=on&page=servers'],
  ['10-servers-add-subscription', 'mock=on&page=servers', async (p) => { await p.getByRole('button', { name: 'Подписка', exact: true }).click(); await p.locator('.top').click(); }],
  ['11-settings', 'mock=on&page=settings'],
  ['12-settings-routing', 'mock=on&page=settings&tab=routing', async (p) => { await p.getByText('Что куда идёт').click(); }],
  ['13-settings-logs', 'mock=on&page=settings&tab=logs'],
];

const shoot = async (browser, w, h, theme, list, suffix) => {
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2, colorScheme: theme, locale: 'ru-RU' });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => { console.error('pageerror', e.message); process.exitCode = 1; });
  for (const [name, q, prep] of list) {
    await page.goto(`${base}?${q}&theme=${theme}&still&nolabel`);
    await page.waitForSelector('.top');
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(350);
    if (prep) { await prep(page); await page.waitForTimeout(300); }
    await page.screenshot({ path: `${out}/${name}-${suffix}.png` });
  }
  await ctx.close();
};

const browser = await chromium.launch();
for (const theme of ['light', 'dark']) await shoot(browser, W, H, theme, shots, theme);
// inside the smallest window allowed by app/main.go (880x600 outer is about 864x560 inside on Windows)
const narrow = shots.filter(([n]) => /0[2468]-|09-|11-/.test(n));
for (const theme of ['light', 'dark']) await shoot(browser, 864, 560, theme, narrow, `${theme}-864x560`);
// inside the proposed default window 960x640 (about 944x600 inside): every Home state and Servers
const sized = shots.filter(([n]) => /^0[1-9]|^09-|^10-/.test(n));
for (const theme of ['light', 'dark']) await shoot(browser, 944, 600, theme, sized, `${theme}-944x600`);
await browser.close();
console.log('done');
