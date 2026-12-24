<script lang="ts">
  import { tick } from 'svelte';
  import { app, api } from '../lib/store.svelte';
  import Icon from '../lib/ui/Icon.svelte';
  import Segmented from '../lib/ui/Segmented.svelte';

  type Lv = 'all' | 'warn' | 'error';
  let level = $state<Lv>('all');
  let q = $state('');
  let box: HTMLDivElement | undefined = $state();

  const lines = $derived(app.logs.filter((l) =>
    (level === 'all' ? l.level !== 'debug' || q : level === 'warn' ? l.level === 'warn' || l.level === 'error' : l.level === 'error')
    && (!q || l.text.toLowerCase().includes(q.toLowerCase()) || l.source.includes(q))));
  const time = (t: number) => (t ? new Date(t * 1000).toLocaleTimeString('ru-RU') : '');

  $effect(() => { void lines.length; void tick().then(() => box && (box.scrollTop = box.scrollHeight)); });

  async function copy() {
    await api.writeClipboard(lines.map((l) => `${time(l.at)} ${l.level.toUpperCase()} ${l.source}: ${l.text}`).join('\n'));
    app.toast('ok', 'Журнал скопирован');
  }
  async function exportDiag() {
    const p = await app.run('diag', () => api.ExportDiagnostics());
    if (p) app.toast('ok', `Сохранено: ${p}`);
  }
</script>

<div class="page logs-page">
<div class="wrap">
<header class="page-head"><h1>Журнал</h1></header>
<div class="tools">
  <Segmented size="sm" value={level} label="Уровень" onchange={(v) => (level = v)}
    options={[{ value: 'all', label: 'Все' }, { value: 'warn', label: 'Предупреждения' }, { value: 'error', label: 'Ошибки' }]} />
  <input class="field" bind:value={q} placeholder="Поиск" aria-label="Поиск по журналу" />
  <span class="sp"></span>
  <button class="btn ghost sm" onclick={copy}><Icon name="copy" size={14} />Копировать</button>
  <button class="btn primary sm" onclick={exportDiag} disabled={app.busy.diag}><Icon name="download" size={14} />Сохранить диагностику</button>
</div>

<div class="out card" bind:this={box}>
  {#each lines as l, i (i)}
    <div class="ln {l.level}">
      <span class="t">{time(l.at)}</span>
      <span class="src">{l.source}</span>
      <span class="msg">{l.text}</span>
    </div>
  {:else}
    <p class="none">Записей нет</p>
  {/each}
</div>
<p class="foot"><Icon name="lock" size={13} />Ссылки подписок, ключи и UUID в журнал и диагностику не попадают</p>
</div>
</div>

<style>
  .logs-page { display: flex; flex-direction: column; overflow: hidden; }
  .logs-page .wrap { width: 100%; flex: 1; min-height: 0; display: flex; flex-direction: column; }
  .tools { display: flex; gap: 8px; align-items: center; margin-bottom: 10px; }
  .tools input { height: 30px; max-width: 200px; border-radius: var(--r-pill); }
  .sp { flex: 1; }
  .out { flex: 1; min-height: 160px; overflow-y: auto; padding: 10px 0; font-family: var(--mono); font-size: var(--t-xs); line-height: 1.75; user-select: text; }
  .ln { display: grid; grid-template-columns: 66px 72px 1fr; gap: 10px; padding: 0 16px; }
  .ln:hover { background: var(--state-hover); }
  .t { color: var(--text-3); }
  .src { color: var(--text-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .warn .msg { color: var(--warn); }
  .error .msg { color: var(--bad); }
  .debug .msg { color: var(--text-3); }
  .none { padding: 0 16px; font-family: var(--font); color: var(--text-2); }
  .foot { display: flex; align-items: center; gap: 6px; font-size: var(--t-xs); color: var(--text-3); margin: 10px 4px 0; flex: none; }
</style>
