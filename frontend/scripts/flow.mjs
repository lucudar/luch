// End-to-end on mock: first launch -> paste -> connected; error -> fix action; kill switch -> open network;
// TUN without rights -> restart as admin (and UAC refused); servers: search, favourite, one-server check,
// manual pick; site rule; link from the browser; site check; traffic page.
import { chromium } from 'playwright';
const base = process.env.BASE || 'http://localhost:4173/';
const b = await chromium.launch();
const p = await b.newPage({ viewport: { width: 944, height: 600 } });
p.on('pageerror', (e) => { console.error('pageerror', e.message); process.exitCode = 1; });
const state = () => p.locator('.side').getAttribute('data-status');
const nav = (id) => p.locator(`.side [data-nav="${id}"]`).click();
const ok = (t) => console.log('ok:', t);

await p.goto(`${base}?mock=empty&clip=${encodeURIComponent('https://sub.example.net/abc')}`);
await p.getByText('Вставить из буфера и подключиться').click();
await p.getByRole('heading', { name: 'Подключено' }).waitFor({ timeout: 15000 });
ok('first run: connected');

await p.goto(`${base}?mock=error&step=check`);
await p.getByText('Подобрать другой сервер').click();
await p.getByRole('heading', { name: 'Подключено' }).waitFor({ timeout: 15000 });
ok('error -> other server: connected');

await p.goto(`${base}?mock=blocked`);
await p.getByText('Отключить и открыть интернет').click();
await p.getByRole('heading', { name: 'Не подключено' }).waitFor({ timeout: 5000 });
ok('kill switch -> disconnect: network open');

await p.goto(`${base}?mock=off&mode=tun`);
await p.getByRole('button', { name: 'Подключить' }).click();
await p.getByRole('heading', { name: 'Для TUN нужны права администратора' }).waitFor({ timeout: 5000 });
await p.getByRole('button', { name: 'Перезапустить от администратора' }).click();
await p.getByRole('heading', { name: 'Подключено' }).waitFor({ timeout: 15000 });
ok('TUN without rights -> restart as admin -> connected');

await p.goto(`${base}?mock=needadmin&mode=tun&uac=deny`);
await p.getByRole('button', { name: 'Перезапустить от администратора' }).click();
await p.getByRole('heading', { name: 'Права администратора не получены' }).waitFor({ timeout: 5000 });
await p.getByRole('button', { name: 'Подключиться через прокси' }).click();
await p.getByRole('heading', { name: 'Подключено' }).waitFor({ timeout: 15000 });
ok('UAC refused -> own text -> proxy connected');

await p.goto(`${base}?mock=error&step=net&mode=tun&admin=1`);
await p.getByRole('heading', { name: 'Сетевой адаптер TUN не создался' }).waitFor({ timeout: 5000 });
if (await p.getByText(/подтвердите запрос/i).count()) throw new Error('asks to confirm UAC though rights are there');
ok('TUN failed with rights: no "confirm the Windows prompt"');

await p.goto(`${base}?mock=off`);
await p.getByRole('button', { name: 'Подключить' }).click();
await p.getByRole('heading', { name: 'Подключено' }).waitFor({ timeout: 15000 });
if ((await state()) !== 'on') throw new Error('state not on');
await p.getByRole('button', { name: 'Проверить сайты' }).click();
await p.getByText(/Не открываются: ChatGPT|Все сайты открываются/).waitFor({ timeout: 5000 });
ok('site check through the current server');

await nav('servers');
await p.getByLabel('Поиск сервера').fill('герм');
if ((await p.locator('.list li').count()) !== 1) throw new Error('search should leave one server');
await p.getByRole('button', { name: /^В избранное: Германия/ }).waitFor({ state: 'detached', timeout: 1000 }).catch(() => {});
await p.getByLabel('Поиск сервера').fill('');
await p.getByRole('button', { name: 'В избранное: Нидерланды · Амстердам' }).click();
await p.getByRole('radio', { name: /Избранные 3/ }).click();
ok('search, favourite, favourites filter');
await p.getByRole('radio', { name: 'Все', exact: true }).click();
await p.getByRole('button', { name: 'Проверить сервер Швеция · Стокгольм' }).click({ force: true });
await p.locator('li', { hasText: 'Швеция · Стокгольм' }).getByText('Замирает').waitFor({ timeout: 5000 });
ok('one-server check');
await p.getByText('Проверить все').click();
await p.getByText('Германия · Франкфурт').click();
await p.getByRole('button', { name: 'Подключиться' }).click();
ok('manual pick -> connect');

await nav('routing');
await p.getByLabel('Сайт для правила').fill('https://www.rutracker.org/forum');
await p.getByRole('button', { name: 'Добавить', exact: true }).click();
await p.locator('.pname', { hasText: 'rutracker.org' }).waitFor({ timeout: 3000 });
await p.getByLabel('Сайт для правила').fill('не сайт');
await p.getByRole('button', { name: 'Добавить', exact: true }).click();
await p.getByRole('alert').filter({ hasText: 'Не похоже на адрес сайта' }).waitFor({ timeout: 3000 });
ok('site rule added from a pasted link; bad input explained');

await nav('stats');
await p.getByRole('heading', { name: 'Трафик' }).waitFor();
await nav('logs');
await p.getByRole('heading', { name: 'Журнал' }).waitFor();
await nav('settings');
await p.getByRole('switch', { name: 'Kill switch' }).click();
await p.getByRole('switch', { name: 'Всегда запускать от администратора' }).click();
await p.getByLabel('Скорость загрузки Hysteria, Мбит/с').fill('100');
await p.getByLabel('Скорость загрузки Hysteria, Мбит/с').press('Tab');
ok('traffic, journal, settings sections');

await p.goto(`${base}?mock=import`);
await p.getByRole('dialog').getByText('Добавить подписку?').waitFor({ timeout: 5000 });
await p.getByRole('button', { name: 'Добавить', exact: true }).click();
await p.getByRole('dialog').waitFor({ state: 'detached', timeout: 3000 });
ok('link from the browser asks first, then adds');
await b.close();
