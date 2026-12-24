<script lang="ts">
  import { app, api } from '../lib/store.svelte';
  import { summarize } from '../lib/routing';
  import { parseSiteRule, addRule as addSite } from '../lib/sites';
  import type { AppRule, ProcessInfo, RuleAction, SiteRule } from '../lib/types';
  import Icon from '../lib/ui/Icon.svelte';
  import Segmented from '../lib/ui/Segmented.svelte';

  let importText = $state('');
  let importing = $state(false);
  let picking = $state(false);
  let procs = $state<ProcessInfo[]>([]);
  let q = $state('');
  let site = $state('');
  let siteAction = $state<RuleAction>('proxy');
  let siteErr = $state('');
  const siteRules = $derived<SiteRule[]>(app.settings?.siteRules ?? []);
  function saveSites(r: SiteRule[]) { void app.saveSettings({ siteRules: r }); }
  function addSiteRule() {
    const r = parseSiteRule(site);
    if ('error' in r) { siteErr = r.error; return; }
    siteErr = '';
    saveSites(addSite(siteRules, r.value, siteAction));
    site = '';
  }

  const profile = $derived(app.profiles.find((p) => p.id === app.settings?.profileID) ?? app.profiles[0]);
  const sum = $derived(summarize(profile?.raw));
  const rules = $derived<AppRule[]>(app.settings?.appRules ?? []);
  const tun = $derived(app.settings?.mode === 'tun');
  const shownProcs = $derived(procs.filter((p) => !rules.some((r) => r.process.toLowerCase() === p.name.toLowerCase()) && p.name.toLowerCase().includes(q.toLowerCase())));

  const actions: { value: RuleAction; label: string; tone: string }[] = [
    { value: 'proxy', label: 'Через VPN', tone: 'accent' },
    { value: 'direct', label: 'Напрямую', tone: 'ok' },
    { value: 'block', label: 'Запретить', tone: 'bad' },
  ];

  async function importProfile() {
    const p = await app.run('imp', () => api.ImportProfile(importText), 'Профиль добавлен');
    if (p === undefined) return;
    importText = ''; importing = false;
    app.profiles = await api.ListProfiles();
    if (p && typeof p === 'object' && 'id' in p) void app.saveSettings({ profileID: p.id });
  }
  async function openPicker() { picking = true; q = ''; procs = await app.listProcesses(); }
  function setRules(r: AppRule[]) { void app.saveSettings({ appRules: r }); }
  function addRule(name: string) {
    const n = name.trim();
    if (!n) return;
    setRules([...rules, { process: n.endsWith('.exe') ? n : `${n}.exe`, action: 'direct' }]);
    q = '';
  }
</script>

<div class="page">
<div class="wrap">
<header class="page-head"><h1>Маршруты</h1></header>
<p class="lead">Что идёт через VPN, а что напрямую. Порядок важности: программы, затем свои правила сайтов, затем профиль.</p>

<h2 class="section-title">Профиль сайтов</h2>
<div class="card group">
  {#each app.profiles as p (p.id)}
    <button class="prof" class:sel={profile?.id === p.id} onclick={() => app.saveSettings({ profileID: p.id })} role="radio" aria-checked={profile?.id === p.id}>
      <span class="radio"></span>
      <span class="p-body"><b>{p.name}</b><small>{p.builtIn ? 'встроенный' : 'ваш профиль'}{p.sourceURL ? ` · ${p.sourceURL.replace(/^https?:\/\//, '')}` : ''}</small></span>
    </button>
  {/each}
  {#if importing}
    <form class="imp" onsubmit={(e) => { e.preventDefault(); void importProfile(); }}>
      <input class="field" bind:value={importText} placeholder="Ссылка, happ://routing/… или JSON Happ/INCY" spellcheck="false" />
      <button type="button" class="btn ghost" onclick={() => (importing = false)}>Отмена</button>
      <button class="btn primary" disabled={!importText.trim() || app.busy.imp}>Добавить</button>
    </form>
  {:else}
    <button class="prof add" onclick={() => (importing = true)}><Icon name="plus" size={16} /><span>Свой профиль маршрутов</span></button>
  {/if}
</div>

{#if profile}
  <details class="more what">
    <summary>Что куда идёт в профиле «{profile.name}»</summary>
    <div class="cols">
      <section><h3><i class="ok"></i>Напрямую</h3><ul>{#each sum.direct as r}<li>{r}</li>{:else}<li class="faint">ничего</li>{/each}</ul></section>
      <section><h3><i class="ac"></i>Через VPN</h3><ul>{#each sum.proxy as r}<li>{r}</li>{/each}{#if sum.rest === 'proxy'}<li class="rest">и всё остальное</li>{/if}</ul></section>
      <section><h3><i class="bad"></i>Блокировать</h3><ul>{#each sum.block as r}<li>{r}</li>{:else}<li class="faint">ничего</li>{/each}</ul></section>
    </div>
    <p>{sum.rest === 'direct' ? 'Всё неперечисленное идёт напрямую.' : 'Всё неперечисленное идёт через VPN.'}{#if sum.dns}{' '}DNS для VPN: <span class="num">{sum.dns}</span>.{/if}</p>
  </details>
{/if}

<h2 class="section-title">Свои правила для сайтов</h2>
<div class="card group">
  {#each siteRules as r, i (r.value)}
    <div class="rule">
      <span class="app-ic"><Icon name="globe" size={16} /></span>
      <span class="pname num">{r.value}</span>
      <Segmented size="sm" value={r.action} options={actions} label={`Правило для ${r.value}`}
        onchange={(v) => saveSites(siteRules.map((x, j) => (j === i ? { ...x, action: v } : x)))} />
      <button class="btn ghost icon sm" aria-label="Убрать правило {r.value}" title="Убрать" onclick={() => saveSites(siteRules.filter((_, j) => j !== i))}><span class="ic"><Icon name="x" size={14} /></span></button>
    </div>
  {:else}
    <p class="empty">Своих правил нет: сайты идут по профилю</p>
  {/each}
  <form class="site-add" onsubmit={(e) => { e.preventDefault(); addSiteRule(); }}>
    <input class="field" bind:value={site} oninput={() => (siteErr = '')} placeholder="Сайт, IP или подсеть: youtube.com, 1.2.3.4, 10.0.0.0/8" spellcheck="false" aria-label="Сайт для правила" aria-invalid={!!siteErr} />
    <Segmented size="sm" value={siteAction} options={actions} label="Куда направить сайт" onchange={(v) => (siteAction = v)} />
    <button class="btn primary sm" disabled={!site.trim()}>Добавить</button>
  </form>
  {#if siteErr}<p class="err" role="alert">{siteErr}</p>{/if}
</div>
<p class="foot">Поддомены тоже попадают под правило: youtube.com включает m.youtube.com</p>

<h2 class="section-title">Программы</h2>
{#if !tun}
  <div class="note">
    <Icon name="info" size={16} />
    <span>Правила для программ работают только в режиме TUN</span>
    <button class="btn sm" onclick={() => app.saveSettings({ mode: 'tun' })}>Включить TUN</button>
  </div>
{/if}
<div class="card group" class:dim={!tun}>
  {#each rules as r, i (r.process)}
    <div class="rule">
      <span class="app-ic"><Icon name="app" size={16} /></span>
      <span class="pname">{r.process}</span>
      <Segmented size="sm" value={r.action} options={actions} label={`Правило для ${r.process}`}
        onchange={(v) => setRules(rules.map((x, j) => (j === i ? { ...x, action: v } : x)))} />
      <button class="btn ghost icon sm" aria-label="Убрать правило {r.process}" title="Убрать" onclick={() => setRules(rules.filter((_, j) => j !== i))}><Icon name="x" size={14} /></button>
    </div>
  {:else}
    <p class="empty">Правил нет: программы идут по правилам сайтов</p>
  {/each}

  {#if picking}
    <div class="picker">
      <div class="pk-head">
        <input class="field" bind:value={q} placeholder="Найти среди запущенных или ввести имя, например game.exe" onkeydown={(e) => e.key === 'Enter' && addRule(q)} />
        <button class="btn ghost" onclick={() => (picking = false)}>Готово</button>
      </div>
      <ul>
        {#each shownProcs as p (p.name)}
          <li><button onclick={() => addRule(p.name)}><span>{p.name}</span><small class="faint">{p.path ?? ''}</small><Icon name="plus" size={14} /></button></li>
        {:else}
          {#if q.trim()}<li><button onclick={() => addRule(q)}><span>Добавить «{q.trim()}»</span><small></small><Icon name="plus" size={14} /></button></li>{/if}
        {/each}
      </ul>
    </div>
  {:else}
    <button class="prof add" onclick={openPicker}><Icon name="plus" size={16} /><span>Добавить программу</span></button>
  {/if}
</div>
<p class="foot">Правило программы важнее правил сайтов</p>
</div>
</div>

<style>
  .group { padding: 4px; }
  .lead { margin: -6px 4px 0; font-size: var(--t-sm); color: var(--text-2); }
  .page-head { margin-bottom: 14px; }
  .site-add { display: flex; gap: 8px; align-items: center; padding: 6px; }
  .site-add input { height: 32px; border-radius: var(--r-pill); padding-left: 14px; }
  .err { margin: 0 14px 8px; font-size: var(--t-xs); color: var(--bad); }
  .prof { width: 100%; display: flex; gap: 14px; align-items: center; padding: 11px 14px; border: 0; border-radius: 12px; background: transparent; cursor: pointer; text-align: left; color: var(--text); }
  .prof:hover { background: var(--state-hover); }
  .prof.add { color: var(--text-2); gap: 10px; font-size: var(--t-sm); }
  .prof.add:hover { color: var(--text); }
  .radio { width: 18px; height: 18px; border-radius: 50%; box-shadow: inset 0 0 0 1.5px var(--line-strong); flex: none; transition: box-shadow .15s; }
  .sel .radio { box-shadow: inset 0 0 0 5.5px var(--accent); }
  .p-body { display: flex; flex-direction: column; min-width: 0; }
  .p-body b { font-weight: 500; }
  .p-body small { font-size: var(--t-xs); color: var(--text-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .imp { display: flex; gap: 6px; padding: 6px; }

  .what { margin: 12px 4px 0; }
  .cols { display: grid; grid-template-columns: repeat(3, 1fr); gap: 18px; margin: 12px 0 !important; }
  h3 { display: flex; align-items: center; gap: 8px; margin: 0 0 8px; font-size: var(--t-xs); font-weight: 600; color: var(--text); }
  h3 i { width: 8px; height: 8px; border-radius: 50%; }
  .ok { background: var(--ok); } .ac { background: var(--text-2); } .bad { background: var(--bad); }
  .cols ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 5px; font-size: var(--t-xs); color: var(--text-2); }
  .rest { color: var(--text); font-weight: 500; }

  .note { display: flex; gap: 10px; align-items: center; padding: 8px 8px 8px 14px; border-radius: var(--r-pill); background: var(--warn-soft); font-size: var(--t-sm); margin-bottom: 8px; }
  .note :global(svg) { color: var(--warn); flex: none; }
  .note span { flex: 1; }
  .dim .rule { opacity: .55; }
  .rule { display: flex; align-items: center; gap: 12px; padding: 8px 10px; }
  .rule + .rule { box-shadow: inset 0 1px 0 var(--line); }
  .app-ic { width: 30px; height: 30px; border-radius: 50%; background: var(--sunk); display: grid; place-items: center; color: var(--text-2); flex: none; }
  .pname { flex: 1; font-size: var(--t-sm); font-weight: 500; min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .empty { margin: 0; padding: 14px; font-size: var(--t-sm); color: var(--text-2); }
  .picker { padding: 6px; }
  .pk-head { display: flex; gap: 6px; }
  .picker ul { list-style: none; margin: 6px 0 0; padding: 0; max-height: 200px; overflow-y: auto; }
  .picker li button { width: 100%; display: grid; grid-template-columns: 150px 1fr 16px; gap: 12px; align-items: center; padding: 7px 10px; border: 0; background: transparent; border-radius: 10px; cursor: pointer; text-align: left; font-size: var(--t-sm); color: var(--text); }
  .picker li button:hover { background: var(--state-hover); }
  .picker small { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: var(--t-xs); }
  .foot { font-size: var(--t-xs); color: var(--text-3); margin: 10px 4px 0; }
</style>
