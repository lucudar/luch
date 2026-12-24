// 0.3.0 additions to the live run (after frontend/scripts/live.mjs), real engine in Wails
// server mode + the lab (cmd/lab with -singbox): the TUN question without administrator
// rights, site check, traffic statistics, a link "from the browser" passed by a second
// start (import-request -> confirmation), favourites, and a freeze of the sing-box server D
// with the switch to another core. Usage (from app/frontend, so playwright resolves):
//   BASE=... CONTROL=... LUCH=/path/to/luch node ../build/live/live-030.mjs <shots> <evidence>
import { chromium } from 'playwright';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';

const [out, ev] = [process.argv[2] || 'shots', process.argv[3] || 'evidence'];
const { BASE, CONTROL, LUCH } = process.env;
mkdirSync(out, { recursive: true });
mkdirSync(ev, { recursive: true });
const steps = [];
const note = (s) => { const l = `${new Date().toISOString().slice(11, 19)} ${s}`; steps.push(l); console.log(l); };
const calls = [];
const browser = await chromium.launch();
const [vw, vh] = (process.env.VIEWPORT || '944x600').split('x').map(Number);
const ctx = await browser.newContext({ viewport: { width: vw, height: vh }, deviceScaleFactor: 2, locale: 'ru-RU', colorScheme: 'light' });
const page = await ctx.newPage();
page.on('pageerror', (e) => note(`PAGE ERROR ${e.message}`));
page.on('response', async (r) => {
  if (!r.url().includes('/wails/')) return;
  let body = ''; try { body = await r.text(); } catch {}
  calls.push({ url: r.url().replace(BASE, '/'), request: ((pd) => pd.slice(0, pd.includes('SaveSettings') ? 4000 : 300))(r.request().postData() || ''), status: r.status(), response: body.slice(0, 500) });
});
const shot = async (n) => { await page.mouse.move(2, 2); await page.waitForTimeout(400); await page.screenshot({ path: `${out}/${n}.png` }); note(`shot ${n}`); };
const nav = (id) => page.locator(`.side [data-nav="${id}"]`).click();
const control = async (q) => (await fetch(`${CONTROL}/${q}`)).text();
const main = () => page.locator('.main').innerText();
// "Не подключено" also contains the word; the status line starts with "Подключено".
const isOn = (t) => /(^|\n)\s*Подключено/.test(t);
const waitOn = () => page.waitForFunction(() => /(^|\n)\s*Подключено/.test(document.querySelector('.main')?.innerText || ''), null, { timeout: 60000, polling: 300 });
let failed = 0;
// Keep the log even when a step throws.
process.on('exit', () => { try { writeFileSync(`${ev}/live-030-steps.log`, steps.join('\n') + '\n'); writeFileSync(`${ev}/live-030-api-calls.json`, JSON.stringify(calls, null, 1)); } catch {} });
const check = (ok, what) => { note(`${ok ? 'PASS' : 'FAIL'} ${what}`); if (!ok) failed++; };

await page.goto(BASE);
await page.waitForSelector('.side');
await nav('home');
// Make sure we are connected (live.mjs ends disconnected).
if (!isOn(await main())) { await page.locator('.power').click(); await waitOn(); }
note(`home: ${(await main()).split('\n').slice(0, 6).join(' | ')}`);

// 1. Site check through the current server (lab servers send everything to a local file,
//    so real sites cannot open here: the point is the round trip and the display).
await page.getByRole('button', { name: /Проверить сайты/ }).click();
await page.waitForFunction(() => /открыва|недоступ|не откры|блок/i.test(document.querySelector('.sites')?.textContent || ''), null, { timeout: 60000 }).catch(() => {});
note(`sites: ${(await page.locator('.sites').innerText().catch(() => '')).replace(/\n/g, ' | ').slice(0, 300)}`);
check(calls.some((c) => c.request.includes('CheckSites')), 'CheckSites called and answered');
await shot('20-home-sites');

// 2. Traffic statistics.
await nav('stats');
await page.waitForTimeout(800);
note(`stats: ${(await main()).replace(/\n/g, ' | ').slice(0, 300)}`);
check(calls.some((c) => c.request.includes('GetUsage') && c.status === 200), 'GetUsage answered');
await shot('21-traffic');

// 3. Favourite: star the first server.
await nav('servers');
const star = page.locator('button[aria-label*="збранн"], button[title*="збранн"]').first();
if (await star.count()) { await star.click(); await page.waitForTimeout(500); }
check(calls.some((c) => c.request.includes('SaveSettings') && c.request.includes('favorites')), 'favourite saved in settings');
await shot('22-servers-favourite');

// 4. A link from the browser: a second start hands it to this copy, which asks first.
execFileSync(LUCH, ['--open', 'happ://add/https://sub.example.net/lab-only'], { env: { ...process.env, WAILS_SERVER_PORT: '18091' }, timeout: 20000 });
await page.getByText(/Добавить .*\?/).first().waitFor({ timeout: 15000 });
const dlg = await page.locator('[role="dialog"], dialog, .dialog, .modal').first().innerText().catch(() => '');
note(`import dialog: ${dlg.replace(/\n/g, ' | ')}`);
check(/sub\.example\.net/.test(dlg) && !/lab-only/.test(dlg), 'dialog shows the host only, not the full link');
await shot('23-import-request');
await page.getByRole('button', { name: 'Не добавлять' }).click();
await page.waitForTimeout(500);
check(calls.some((c) => c.request.includes('ConfirmImport')), 'ConfirmImport(false) sent; nothing added');

// 5. TUN without administrator rights: a question, not an error; restart is not offered
//    by Linux, so the button reports that.
await nav('settings');
await page.getByRole('radio', { name: 'TUN', exact: true }).first().click();
await page.waitForTimeout(1500);
await nav('home');
if (!/Нужны права|администратор/i.test(await main())) { await page.locator('.power').click(); }
await page.getByRole('button', { name: /Перезапустить от администратора/ }).waitFor({ timeout: 30000 });
note(`need admin: ${(await main()).split('\n').slice(0, 8).join(' | ')}`);
check(calls.some((c) => c.response.includes('"needAdmin":true')) || /нужны права администратора/i.test(await main()), 'TUN without rights: the question is shown (status.needAdmin)');
await shot('24-home-need-admin');
await page.getByRole('button', { name: /Перезапустить от администратора/ }).click();
await page.waitForTimeout(1500);
note(`after restart click: ${(await main()).split('\n').slice(0, 8).join(' | ')}`);
check(calls.some((c) => c.request.includes('RestartAsAdmin')), 'RestartAsAdmin called (Linux answers: not supported)');
await shot('25-home-restart-refused');
await nav('settings');
await page.getByRole('radio', { name: 'Прокси', exact: true }).first().click();
await page.waitForTimeout(800);
await nav('home');
check(!/Перезапуск не удался|нужны права администратора/i.test(await main()) && (await page.locator('.power').count()) > 0, 'after switching to proxy the admin question is gone');
await shot('25b-home-proxy-again');

// 6. Freeze the sing-box server D while on it: the engine leaves for an Xray server.
await nav('home');
if (!isOn(await main())) { await page.locator('.power').click(); await waitOn(); }
const cur = /\(([A-Z])\)/.exec(await main())?.[1];
note(`current server letter: ${cur}`);
if (cur === 'D') {
  const t0 = Date.now();
  note(`lab: ${await control('freeze?srv=D&on=1')}`);
  await page.waitForFunction(() => { const t = document.querySelector('.main')?.innerText || ''; return /(^|\n)\s*Подключено/.test(t) && !/\(D\)/.test(t); }, null, { timeout: 120000, polling: 300 });
  check(true, `left frozen sing-box server D for ${/\(([A-Z])\)/.exec(await main())?.[1]} in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  await shot('26-home-left-singbox');
  await control('freeze?on=0');
} else {
  note('sing-box server D is not current; its freeze is covered by live.mjs or the Go test TestSwitchBetweenXrayAndSingBox');
}
writeFileSync(`${ev}/live-030-steps.log`, steps.join('\n') + '\n');
writeFileSync(`${ev}/live-030-api-calls.json`, JSON.stringify(calls, null, 1));
await browser.close();
note(`done, failed checks: ${failed}`);
process.exit(failed ? 1 : 0);
