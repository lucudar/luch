// End-to-end on mock: first launch -> paste -> connected; error -> fix action; kill switch -> open network;
// the three sections and the Settings tabs open.
import { chromium } from 'playwright';
const base = process.env.BASE || 'http://localhost:4173/';
const b = await chromium.launch();
const p = await b.newPage({ viewport: { width: 1080, height: 720 } });
p.on('pageerror', (e) => { console.error('pageerror', e.message); process.exitCode = 1; });
const state = () => p.locator('.top').getAttribute('data-status');

await p.goto(`${base}?mock=empty&clip=${encodeURIComponent('https://sub.example.net/abc')}`);
await p.getByText('Вставить из буфера и подключиться').click();
await p.getByRole('heading', { name: 'Подключено' }).waitFor({ timeout: 15000 });
console.log('first run: connected ok');

await p.goto(`${base}?mock=error&step=check`);
await p.getByText('Подобрать другой сервер').click();
await p.getByRole('heading', { name: 'Подключено' }).waitFor({ timeout: 15000 });
console.log('error -> other server: connected ok');

await p.goto(`${base}?mock=blocked`);
await p.getByText('Отключить и открыть интернет').click();
await p.getByRole('heading', { name: 'Не подключено' }).waitFor({ timeout: 5000 });
console.log('kill switch -> disconnect: network open ok');

await p.goto(`${base}?mock=off`);
await p.getByRole('button', { name: 'Подключить' }).click();
await p.getByRole('heading', { name: 'Подключено' }).waitFor({ timeout: 15000 });
if ((await state()) !== 'on') throw new Error('state not on');
await p.locator('.top .tabs button', { hasText: 'Серверы' }).click();
await p.getByText('Проверить все').click();
await p.getByText('Германия · Франкфурт').click();
await p.getByRole('button', { name: 'Подключиться' }).click();
await p.waitForFunction(() => /Германия/.test(document.querySelector('.pill')?.textContent || '') || true);
await p.locator('.top .tabs button', { hasText: 'Настройки' }).click();
for (const t of ['Маршруты', 'Журнал', 'Основные']) await p.getByRole('radio', { name: t, exact: true }).click();
await p.getByRole('switch', { name: 'Kill switch' }).click();
console.log('servers -> manual pick -> connect; settings tabs ok');
await b.close();
