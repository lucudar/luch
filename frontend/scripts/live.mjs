// Live run of the real app (Go engine in Wails server mode + this UI) against the local lab
// (cmd/lab). Drives the UI like a person, saves screenshots and a record of every runtime
// call and event. Usage:
//   BASE=http://127.0.0.1:8090/ CONTROL=http://127.0.0.1:7999 SUB=<sub url> node scripts/live.mjs <shotsDir> <evidenceDir>
import { chromium } from 'playwright';
import { execSync, spawn } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';

const [out, ev] = [process.argv[2] || 'shots', process.argv[3] || 'evidence'];
const { BASE, CONTROL, SUB } = process.env;
mkdirSync(out, { recursive: true });
mkdirSync(ev, { recursive: true });
const steps = [];
const note = (s) => { const line = `${new Date().toISOString().slice(11, 19)} ${s}`; steps.push(line); console.log(line); };
const calls = [];
const events = {};

const browser = await chromium.launch();
// VIEWPORT=944x600 is the inside of the 960x640 window (main.go).
const [vw, vh] = (process.env.VIEWPORT || '1100x720').split('x').map(Number);
const ctx = await browser.newContext({ viewport: { width: vw, height: vh }, deviceScaleFactor: 2, locale: 'ru-RU', colorScheme: 'light' });
await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(BASE).origin });
const page = await ctx.newPage();
page.on('pageerror', (e) => note(`PAGE ERROR ${e.message}`));
page.on('response', async (r) => {
  if (!r.url().includes('/wails/')) return;
  const req = r.request();
  let body = '';
  try { body = await r.text(); } catch {}
  calls.push({ url: r.url().replace(BASE, '/'), request: (req.postData() || '').slice(0, 400), status: r.status(), response: body.slice(0, 700) });
});
page.on('websocket', (ws) => ws.on('framereceived', (f) => {
  const m = /"name"\s*:\s*"([a-z]+)"/.exec(String(f.payload));
  if (m) events[m[1]] = (events[m[1]] || 0) + 1;
}));
const shot = async (name) => { await page.mouse.move(2, 2); await page.waitForTimeout(400); await page.screenshot({ path: `${out}/${name}.png` }); note(`shot ${name}`); };
// State word of the sidebar (data-word is set on every page, also where the word is hidden).
const railText = async () => (await page.locator('.side').getAttribute('data-word')) || '';
const waitRail = async (re, ms = 90000) => {
  await page.waitForFunction((src) => new RegExp(src).test(document.querySelector('.side')?.dataset.word || ''), re.source, { timeout: ms });
};
// Sections in the left sidebar. Old calls pass a v2 Settings tab: it is its own section now.
const NAV = { 'Главная': 'home', 'Серверы': 'servers', 'Настройки': 'settings', 'Маршруты': 'routing', 'Журнал': 'logs', 'Основные': 'settings', 'Трафик': 'stats' };
const go = async (section, tab) => {
  await page.locator(`.side [data-nav="${NAV[tab || section] || 'home'}"]`).click();
  await page.waitForTimeout(200);
};
const control = (q) => fetch(`${CONTROL}/${q}`).then((r) => r.text());

await page.goto(BASE);
await page.waitForSelector('.side', { timeout: 20000 });
await page.evaluate(() => document.fonts.ready);
await shot('01-start-empty');

// Paste the subscription with the button, like a person would.
await page.evaluate((t) => navigator.clipboard.writeText(t), SUB);
await page.getByText('Вставить из буфера и подключиться').click();
note('pasted subscription with the button');
await waitRail(/Подключено/);
note(`connected: ${(await page.locator('.main').innerText()).split('\n').slice(0, 6).join(' | ')}`);

// Real traffic through the client's local HTTP proxy (port from the journal).
await go('Настройки', 'Журнал');
await page.waitForTimeout(500);
const logText = await page.locator('.main').innerText();
const http = /HTTP 127\.0\.0\.1:(\d+)/.exec(logText)?.[1];
note(`local HTTP proxy port from the journal: ${http}`);
let traffic;
if (http) {
  traffic = spawn('bash', ['-c', `while true; do curl -s -m 6 -o /dev/null -w '%{size_download}\\n' -x http://127.0.0.1:${http} 'http://203.0.113.80/blob?bytes=4000000'; sleep 0.2; done`], { stdio: ['ignore', 'pipe', 'ignore'] });
  let got = 0;
  traffic.stdout.on('data', (d) => { for (const n of String(d).trim().split('\n')) got += Number(n) || 0; });
  traffic.total = () => got;
}
await go('Главная');
await page.waitForTimeout(4000);
note(`downloaded through the client so far: ${traffic?.total()} bytes`);
await shot('02-home-on-traffic');

await go('Серверы');
await shot('03-servers-probed');
await go('Серверы'); // subscriptions live on the Servers page now
await shot('04-subscriptions');

// Freeze the current server after 16 KB, like TSPU.
await go('Главная');
const before = await page.locator('.main').innerText();
// Lab servers are named "... (A)" to "... (D)" (D is the sing-box one). Freeze whichever is current;
// no silent fallback: freezing a server that is not in use would make the switch check meaningless.
const cur = /\(([A-Z])\)/.exec(before)?.[1];
if (!cur) throw new Error(`current lab server not found on Home: ${before.slice(0, 200)}`);
note(`before freeze: ${before.split('\n').slice(0, 4).join(' | ')}`);
note(`lab: ${await control(`freeze?srv=${cur}&on=1`)}`.trim());
const tFreeze = Date.now();
try {
  await waitRail(/Меняем сервер/, 90000);
  note(`switching shown ${((Date.now() - tFreeze) / 1000).toFixed(1)} s after the freeze began`);
  await shot('05-home-switching');
} catch { note('switching state not caught on screen (too fast)'); }
await page.waitForFunction((c) => /Подключено/.test(document.querySelector('.side')?.dataset.word || '') &&
  !new RegExp('\\(' + c + '\\)').test(document.querySelector('.main')?.textContent || ''), cur, { timeout: 120000, polling: 200 });
note(`left the frozen server after ${((Date.now() - tFreeze) / 1000).toFixed(1)} s: ${(await page.locator('.main').innerText()).split('\n').slice(0, 5).join(' | ')}`);
const t0 = traffic?.total() ?? 0;
await page.waitForTimeout(5000);
note(`traffic after switch: +${(traffic?.total() ?? 0) - t0} bytes in 5 s`);
await shot('06-home-after-switch');
await go('Серверы');
await shot('07-servers-after-freeze');

// Kill switch: turn it on in Settings, then crash the core.
await go('Настройки', 'Основные');
await page.getByRole('switch', { name: 'Kill switch' }).click();
await page.waitForTimeout(3000);
await shot('08-settings-killswitch-on');
await go('Главная');
const luch = execSync('pgrep -n -x luch').toString().trim();
const core = execSync(`ps -o pid=,etimes=,comm= --ppid ${luch} | awk '$3=="xray"' | sort -k2 -n -r | head -1`).toString().trim().split(/\s+/)[0];
// The core binary is made unrunnable for a moment, so the restart fails and the closed
// network stays on screen; then it comes back and "Переподключиться" is pressed.
execSync('chmod -x /workspace/live/core/xray');
note(`killing the running core pid ${core} (child of luch ${luch}); core binary temporarily not executable`);
execSync(`kill -9 ${core}`);
await page.getByText('Сайты не открываются: включён kill switch').waitFor({ timeout: 15000 });
note('kill switch banner shown: network closed');
await page.waitForTimeout(7000);
note(`rail: ${(await railText()).replace(/\n/g, ' ')}`);
await shot('09-home-killswitch-blocked');
execSync('chmod +x /workspace/live/core/xray');
await page.getByText('Переподключиться').click();
await waitRail(/Подключено/, 60000);
note('core back, reconnected with the button; banner gone: ' + !(await page.getByText('Интернет закрыт').count()));

await go('Настройки', 'Маршруты');
await shot('10-routing');
await go('Настройки', 'Основные');
await shot('11-settings');
await go('Настройки', 'Журнал');
await page.getByText('Сохранить диагностику').click();
await page.waitForTimeout(1500);
await shot('12-logs-diagnostics-saved');

// Fragmentation: DPI that freezes whole ClientHellos on A; "Проверить все" with "Авто".
note(`lab: ${await control('freeze?on=0')} ${await control('dpi?srv=A,C&on=1')}`.replace(/\n/g, ' '));
await go('Серверы');
await page.getByText('Проверить все').click();
await page.waitForFunction(() => !/Проверяем…/.test(document.querySelector('.main')?.textContent || ''), null, { timeout: 90000 });
note(`servers after DPI probe: ${(await page.locator('.main').innerText()).replace(/\n/g, ' | ').slice(0, 600)}`);
await shot('13-servers-dpi-fragment');
note(`lab relays: ${await control('info')}`);

// Disconnect with the power button.
await go('Главная');
await page.locator('button.power').click();
await waitRail(/Не подключено/, 30000);
await shot('14-home-off');
await go('Настройки', 'Основные');
await page.getByText('Тёмная').click();
await go('Главная');
await shot('15-home-off-dark');

traffic?.kill();
await go('Настройки', 'Журнал');
await page.waitForTimeout(500);
writeFileSync(`${ev}/live-app-journal.txt`, await page.locator('.main').innerText());
writeFileSync(`${ev}/live-steps.log`, steps.join('\n') + '\n');
writeFileSync(`${ev}/live-api-calls.json`, JSON.stringify({ events, calls }, null, 1));
note(`events received: ${JSON.stringify(events)}; runtime calls: ${calls.length}`);
await browser.close();
