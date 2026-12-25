// Browser acceptance check on the existing mock app, not a native Windows check.
// npm run build:mock; vite preview --outDir dist-mock --port 4173
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';

const base = process.env.BASE || 'http://localhost:4173/';
const out = process.env.OUT || '/tmp/report-ui';
mkdirSync(out, { recursive: true });
const browser = await chromium.launch();
try {
  for (const theme of ['light', 'dark']) for (const [width,height] of [[944,600],[864,560]]) {
    const ctx = await browser.newContext({ viewport:{width,height}, colorScheme:theme, locale:'ru-RU' });
    const page = await ctx.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(`${base}?mock=error&step=check&theme=${theme}&still&nolabel`);
    await page.getByRole('button', {name:'Собрать отчёт для разработчика',exact:true}).click();
    const busy = page.getByRole('button',{name:'Собираем отчёт…',exact:true});
    await busy.waitFor();
    assert.ok(await busy.isDisabled());
    await page.getByText(/Файл сохранён:/).waitFor();
    await page.getByRole('button',{name:'Открыть папку',exact:true}).click();
    await page.screenshot({path:`${out}/home-${theme}-${width}.png`});
    // Moving to Logs keeps the resulting file, without forcing another speed test.
    await page.locator('[data-nav="logs"]').click();
    await page.getByText(/Файл сохранён:/).waitFor();
    assert.equal(await page.getByRole('button',{name:'Собрать отчёт для разработчика',exact:true}).count(),1);
    await page.getByRole('button',{name:'Собрать отчёт для разработчика',exact:true}).click();
    await page.getByRole('button',{name:'Собираем отчёт…',exact:true}).waitFor();
    await page.getByText(/Файл сохранён:/).waitFor();
    await page.screenshot({path:`${out}/logs-${theme}-${width}.png`});
    const overflow = await page.evaluate(()=>document.documentElement.scrollWidth > innerWidth);
    assert.equal(overflow,false);
    assert.deepEqual(errors,[]);
    await ctx.close();
  }
  console.log('Report browser flow: 4 viewports/themes, Home → collect → reveal → Logs → collect: PASS');
} finally {
  await browser.close();
}
