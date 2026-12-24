// Screenshots of every screen and state on mock data, light and dark, at the two window sizes
// that matter on Windows: 944x600 (inside the default 960x640 window) and 864x560 (inside the minimum 880x600).
// Usage: npm run build:mock && npx vite preview --outDir dist-mock --port 4173 & node scripts/shots.mjs [outDir]
// Settings are those of a fresh install (system proxy); states that need TUN pass &mode=tun.
import { chromium } from 'playwright';
import { mkdirSync } from 'node:fs';

const out = process.argv[2] || 'shots';
const base = process.env.BASE || 'http://localhost:4173/';
mkdirSync(out, { recursive: true });

const shots = [
  ['01-start-empty', 'mock=empty'],
  ['02-home-off', 'mock=off'],
  ['03-home-connecting', 'mock=connecting'],
  ['04-home-on', 'mock=on'],
  ['04b-home-sites', 'mock=on', async (p) => { await p.getByRole('button', { name: 'Проверить сайты' }).click(); await p.getByText(/Открываются \d|Все сайты|сайты не открываются/).waitFor(); }],
  ['05-home-switching', 'mock=switching'],
  ['06-home-error-traffic', 'mock=error&step=check'],
  ['07-home-tun-need-admin', 'mock=needadmin&mode=tun'],
  ['07b-home-tun-uac-refused', 'mock=needadmin&mode=tun&uac=deny', async (p) => { await p.getByRole('button', { name: 'Перезапустить от администратора' }).click(); await p.getByText('Права администратора не получены').waitFor(); }],
  ['07a-home-tun-need-admin-checked', 'mock=needadmin&mode=tun', async (p) => { await p.locator('input.check').check(); }],
  ['07c-home-tun-failed-with-rights', 'mock=error&step=net&mode=tun&admin=1'],
  ['07d-home-error-sub', 'mock=error&step=sub'],
  ['08-home-killswitch', 'mock=blocked'],
  ['08b-home-notice', 'mock=notice'],
  ['08c-home-import-request', 'mock=import', async (p) => { await p.getByRole('dialog').waitFor(); }],
  ['09-servers', 'mock=on&page=servers'],
  ['09b-servers-search', 'mock=on&page=servers', async (p) => { await p.getByLabel('Поиск сервера').fill('tls'); await p.getByRole('radio', { name: /Работают/ }).click(); }],
  ['09d-servers-singbox', 'mock=on&page=servers', async (p) => { await p.getByLabel('Поиск сервера').fill('sing-box'); }],
  ['09c-servers-checking-one', 'mock=on&page=servers', async (p) => { await p.getByRole('button', { name: 'Проверить сервер Швеция · Стокгольм' }).click({ force: true }); await p.waitForTimeout(150); }],
  ['10-servers-add-subscription', 'mock=on&page=servers', async (p) => { await p.getByRole('button', { name: 'Подписка', exact: true }).click(); await p.locator('h1').click(); }],
  ['11-routing', 'mock=on&page=routing'],
  ['11b-routing-profile-open', 'mock=on&page=routing', async (p) => { await p.getByText('Что куда идёт').click(); }],
  ['12-stats', 'mock=on&page=stats'],
  ['13-settings', 'mock=on&page=settings'],
  ['13b-settings-bottom', 'mock=on&page=settings', async (p) => { await p.locator('.page').evaluate((e) => (e.scrollTop = e.scrollHeight)); }],
  ['14-logs', 'mock=on&page=logs'],
  ['15-servers-600', 'mock=on&page=servers&many=600'],
];
const only = process.env.ONLY ? new RegExp(process.env.ONLY) : null;

const shoot = async (browser, w, h, theme) => {
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2, colorScheme: theme, locale: 'ru-RU' });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => { console.error('pageerror', e.message); process.exitCode = 1; });
  for (const [name, q, prep] of shots) {
    if (only && !only.test(name)) continue;
    await page.goto(`${base}?${q}&theme=${theme}&still&nolabel`);
    await page.waitForSelector('.side');
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(350);
    if (prep) { await prep(page); await page.waitForTimeout(300); }
    // layout check: nothing wider than the window, Home fits without scrolling
    const bad = await page.evaluate(() => {
      const r = [];
      if (document.documentElement.scrollWidth > innerWidth) r.push('horizontal overflow');
      const home = document.querySelector('.home');
      if (home && home.scrollHeight > home.clientHeight + 1) r.push(`home scrolls ${home.scrollHeight - home.clientHeight}px`);
      return r;
    });
    if (bad.length) console.log(`WARN ${name} ${w}x${h} ${theme}: ${bad.join(', ')}`);
    await page.screenshot({ path: `${out}/${name}-${theme}-${w}x${h}.png` });
  }
  await ctx.close();
};

const browser = await chromium.launch();
for (const [w, h] of [[944, 600], [864, 560]]) for (const theme of ['light', 'dark']) await shoot(browser, w, h, theme);
await browser.close();
console.log('done');
