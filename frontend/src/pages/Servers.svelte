<script lang="ts">
  import { app, api } from '../lib/store.svelte';
  import { protoLine, kbps, probeRank, plural, bytes, expiry, ago, plain } from '../lib/format';
  import type { Server } from '../lib/types';
  import Icon from '../lib/ui/Icon.svelte';
  import Flag from '../lib/ui/Flag.svelte';
  import ProbeState from '../lib/ui/ProbeState.svelte';
  import Segmented from '../lib/ui/Segmented.svelte';

  type Filter = 'all' | 'ok' | 'bad';
  let filter = $state<Filter>('all');
  let url = $state('');
  let open = $state<Record<string, boolean>>({});
  let confirmDel = $state('');

  const sel = $derived(app.settings?.serverID ?? '');
  const connectedID = $derived(app.status.state === 'on' || app.status.state === 'switching' ? app.status.serverID : '');
  const rank = (x: Server) => (x.unsupported ? 9 : probeRank[app.probes[x.id]?.state ?? 'unknown']);
  const groups = $derived(app.subs.map((sub) => {
    const list = app.servers.filter((x) => x.subID === sub.id)
      .filter((x) => filter === 'all' || (filter === 'ok' ? rank(x) <= 1 : rank(x) >= 3))
      .sort((a, b) => rank(a) - rank(b) || (app.probes[b.id]?.kbps ?? 0) - (app.probes[a.id]?.kbps ?? 0));
    return { sub, list, total: app.servers.filter((x) => x.subID === sub.id).length };
  }));
  const counts = $derived.by(() => {
    let ok = 0, bad = 0;
    for (const x of app.servers) { const r = rank(x); if (r <= 1) ok++; else if (r >= 3 && r < 9) bad++; }
    return { ok, bad };
  });

  function pick(id: string) { void app.saveSettings({ serverID: id }); }
  function connectTo(id: string) { pick(id); void app.connect(id); }

  async function refresh() { app.subs = await api.ListSubscriptions(); await app.loadServers(); }
  async function add() {
    const r = await app.run('add', () => api.ImportText(url), 'Подписка добавлена');
    if (r === undefined) return;
    url = ''; app.adding = false; await refresh(); void app.probeAll('');
  }
  async function paste() { url = (await api.readClipboard().catch(() => '')).trim(); }
  async function update(id: string) { await app.run(`u${id}`, () => api.UpdateSubscription(id), 'Подписка обновлена'); await refresh(); }
  async function remove(id: string) { await app.run(`d${id}`, () => api.RemoveSubscription(id)); confirmDel = ''; await refresh(); }
</script>

<div class="page">
  <div class="wrap">
    <header class="page-head">
      <h1>Серверы</h1>
      <div class="h-act">
        <button class="btn" onclick={() => (app.adding = !app.adding)} aria-expanded={app.adding}><Icon name="plus" size={16} />Подписка</button>
        <button class="btn primary" onclick={() => app.probeAll('')} disabled={app.probing}>
          <span class="ic" class:spinning={app.probing}><Icon name="refresh" size={16} /></span>{app.probing ? 'Проверяем…' : 'Проверить все'}
        </button>
      </div>
    </header>

    {#if app.adding || app.subs.length === 0}
      <form class="add card" onsubmit={(e) => { e.preventDefault(); void add(); }}>
        <input class="field" bind:value={url} placeholder="Ссылка подписки или ключи vless://, vmess://, trojan://" spellcheck="false" />
        <button type="button" class="btn ghost" onclick={paste}><Icon name="clipboard" size={16} />Из буфера</button>
        <button class="btn accent" disabled={!url.trim() || app.busy.add}>Добавить</button>
      </form>
    {/if}

    <div class="tools">
      <Segmented size="sm" value={filter} onchange={(v) => (filter = v)} label="Фильтр" options={[
        { value: 'all', label: 'Все' },
        { value: 'ok', label: `Работают ${counts.ok}` },
        { value: 'bad', label: `Не работают ${counts.bad}` },
      ]} />
      <details class="more"><summary>Как проверяем</summary><p>Через каждый сервер скачиваем небольшой файл. Если трафик обрывается на первых килобайтах, сервер помечается «Замирает»: так обычно режет ТСПУ. Сервер, который работает только с фрагментацией TLS, помечен отдельно.</p></details>
    </div>

    <button class="auto card" class:sel={sel === ''} onclick={() => pick('')}>
      <span class="a-ic"><Icon name="zap" size={18} /></span>
      <span class="a-body"><b>Авто</b><small>Лучший по проверке, при сбое сам перейдёт на другой</small></span>
      {#if sel === ''}<Icon name="check" size={18} stroke={2.2} />{/if}
    </button>

    {#each groups as g (g.sub.id)}
      {@const e = expiry(g.sub.expiresAt)}
      <section class="group">
        <header class="g-head">
          <div class="g-title">
            <h2>{g.sub.name}</h2>
            <span class="g-meta num">
              {g.total} {plural(g.total, 'сервер', 'сервера', 'серверов')}
              · {#if g.sub.total}{bytes(g.sub.used)} из {bytes(g.sub.total)}{:else}{bytes(g.sub.used)}, без лимита{/if}
              · <span class:warn={e.soon}>{e.text}</span>
            </span>
          </div>
          <div class="g-act">
            <button class="btn ghost sm icon" title="Обновить подписку" aria-label="Обновить подписку {g.sub.name}" onclick={() => update(g.sub.id)} disabled={app.busy[`u${g.sub.id}`]}>
              <span class="ic" class:spinning={app.busy[`u${g.sub.id}`]}><Icon name="refresh" size={15} /></span>
            </button>
            <button class="btn ghost sm icon" title="Ещё" aria-label="Ещё о подписке {g.sub.name}" aria-expanded={!!open[g.sub.id]} onclick={() => (open = { ...open, [g.sub.id]: !open[g.sub.id] })}><Icon name="more" size={18} stroke={2.6} /></button>
          </div>
        </header>

        {#if g.sub.lastError}
          <p class="g-err"><Icon name="alert" size={14} /><span>{plain(g.sub.lastError)} Пока работают серверы из прошлого обновления.</span></p>
        {/if}
        {#if g.sub.announce}<p class="g-ann"><Icon name="megaphone" size={14} /><span>{g.sub.announce}</span></p>{/if}

        {#if open[g.sub.id]}
          <div class="g-more">
            <span class="faint">Обновлена {ago(g.sub.updatedAt)}, сама обновляется раз в {g.sub.updateHours || 24} ч</span>
            <span class="sp"></span>
            {#if g.sub.supportURL}<button class="btn sm ghost" onclick={() => api.openURL(g.sub.supportURL)}><Icon name="help" size={14} />Поддержка</button>{/if}
            {#if g.sub.webURL}<button class="btn sm ghost" onclick={() => api.openURL(g.sub.webURL)}><Icon name="external" size={14} />Кабинет</button>{/if}
            {#if confirmDel === g.sub.id}
              <button class="btn sm danger" onclick={() => remove(g.sub.id)}>Удалить вместе с серверами</button>
              <button class="btn sm ghost" onclick={() => (confirmDel = '')}>Отмена</button>
            {:else}
              <button class="btn sm ghost" onclick={() => (confirmDel = g.sub.id)}><Icon name="trash" size={14} />Удалить</button>
            {/if}
          </div>
        {/if}

        {#if g.list.length === 0}
          <p class="empty">{g.total ? 'Под фильтр ничего не попало.' : 'Подписка не отдала серверов.'}</p>
        {:else}
          <ul class="list card">
            {#each g.list as x (x.id)}
              {@const p = app.probes[x.id]}
              <li class:sel={sel === x.id} class:off={!!x.unsupported}>
                <button class="row" onclick={() => !x.unsupported && pick(x.id)} disabled={!!x.unsupported}>
                  <Flag code={x.country} size={24} />
                  <span class="name">
                    <b>{x.name}{#if connectedID === x.id}<span class="now">сейчас</span>{/if}</b>
                    <small>{protoLine(x)}{#if p?.fragment}<span class="frag">{' · '}с фрагментацией</span>{/if}</small>
                    {#if x.unsupported || (p?.reason && p.state !== 'ok')}<span class="why" title={plain(x.unsupported || p?.reason)}>{plain(x.unsupported || p?.reason)}</span>{/if}
                  </span>
                  <span class="speed num">{#if p && (p.state === 'ok' || p.state === 'slow')}{kbps(p.kbps)}{/if}</span>
                  <span class="st"><ProbeState probe={p} unsupported={!!x.unsupported} /></span>
                  <span class="tick">{#if sel === x.id}<Icon name="check" size={16} stroke={2.2} />{/if}</span>
                </button>
                {#if sel === x.id && connectedID !== x.id && !x.unsupported}
                  <button class="btn sm accent go" onclick={() => connectTo(x.id)}>Подключиться</button>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
      </section>
    {/each}
  </div>
</div>

<style>
  .h-act { display: flex; gap: 8px; }
  .spinning { display: inline-flex; animation: spin 1s linear infinite; }
  .add { display: flex; gap: 6px; padding: 6px; margin-bottom: 14px; border-radius: var(--r-pill); }
  .add input { border-radius: var(--r-pill); padding-left: 16px; }
  .tools { display: flex; align-items: center; gap: 16px; margin-bottom: 12px; flex-wrap: wrap; }
  .tools details { flex: 1; min-width: 200px; }

  .auto { width: 100%; display: flex; align-items: center; gap: 14px; padding: 12px 18px 12px 12px; border: 0; text-align: left; cursor: pointer; color: var(--text); }
  .auto:hover { background: color-mix(in srgb, var(--surface), var(--text) 4%); }
  .a-ic { width: 36px; height: 36px; border-radius: 50%; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); flex: none; }
  .a-body { flex: 1; display: flex; flex-direction: column; }
  .a-body b { font-weight: 600; }
  .a-body small { color: var(--text-2); font-size: var(--t-xs); }
  .auto.sel { box-shadow: inset 0 0 0 1.5px var(--accent) !important; }
  .auto :global(svg:last-child) { color: var(--accent); }

  .group { margin-top: 26px; }
  .g-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 0 4px 8px; }
  .g-title { display: flex; align-items: baseline; gap: 10px; min-width: 0; flex-wrap: wrap; }
  h2 { margin: 0; font-size: var(--t-lg); font-weight: 600; }
  .g-meta { font-size: var(--t-xs); color: var(--text-3); }
  .g-act { display: flex; gap: 2px; flex: none; }
  .g-err, .g-ann { display: flex; gap: 8px; align-items: flex-start; margin: 0 0 8px; padding: 9px 12px; border-radius: var(--r-sm); font-size: var(--t-xs); }
  .g-err { background: var(--warn-soft); color: var(--text); }
  .g-err :global(svg) { color: var(--warn); flex: none; margin-top: 1px; }
  .g-ann { color: var(--text-2); padding: 0 4px; }
  .g-ann :global(svg) { flex: none; margin-top: 1px; }
  .g-more { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; padding: 0 0 10px 4px; font-size: var(--t-xs); }
  .sp { flex: 1; }
  .empty { color: var(--text-2); font-size: var(--t-sm); margin: 0; padding: 8px 4px; }
  .warn { color: var(--warn); }

  .list { list-style: none; margin: 0; padding: 4px; }
  .list li { position: relative; }
  .list li + li::before { content: ''; position: absolute; left: 52px; right: 12px; top: 0; height: 1px; background: var(--line); }
  .row { width: 100%; display: grid; grid-template-columns: 24px minmax(0, 1fr) 84px 124px 18px; align-items: center; gap: 14px; padding: 10px 12px; border: 0; background: transparent; text-align: left; cursor: pointer; border-radius: 12px; color: var(--text); }
  .row:hover:not(:disabled) { background: var(--state-hover); }
  .row:disabled { cursor: default; }
  .name { min-width: 0; display: flex; flex-direction: column; }
  .name b { font-weight: 500; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; display: flex; align-items: center; gap: 8px; }
  .name small { font-size: var(--t-xs); color: var(--text-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .why { font-size: var(--t-xs); color: var(--text-2); line-height: 1.35; margin-top: 2px; overflow-wrap: anywhere; }
  .frag { color: var(--warn); }
  .now { font-size: 11px; font-weight: 600; color: var(--accent); background: var(--accent-soft); padding: 1px 8px; border-radius: var(--r-pill); }
  .speed { font-size: var(--t-xs); color: var(--text-2); text-align: right; }
  .tick { color: var(--accent); display: flex; }
  .off .name, .off :global(.flag) { opacity: .45; }
  .sel .row { background: var(--accent-soft); }
  .sel .row:hover { background: var(--accent-soft); }
  .go { position: absolute; right: 50px; top: 50%; transform: translateY(-50%); }
  .sel:has(.go) .st, .sel:has(.go) .speed { visibility: hidden; }
  @media (max-width: 900px) { .row { grid-template-columns: 24px minmax(0, 1fr) 76px 118px 16px; gap: 10px; } }
</style>
