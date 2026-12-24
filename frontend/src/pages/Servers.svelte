<script lang="ts">
  import { app, api } from '../lib/store.svelte';
  import { protoLine, kbps, plural, bytes, expiry, ago, plain } from '../lib/format';
  import { matches, passes, sortServers, countStates, type ServerFilter, type ServerSort } from '../lib/servers';
  import type { Server } from '../lib/types';
  import Icon from '../lib/ui/Icon.svelte';
  import Flag from '../lib/ui/Flag.svelte';
  import ProbeState from '../lib/ui/ProbeState.svelte';
  import Segmented from '../lib/ui/Segmented.svelte';

  // Rows are added as the list scrolls: 500+ servers do not all render at once.
  const STEP = 80;
  let limit = $state(STEP);
  let filter = $state<ServerFilter>('all');
  let sort = $state<ServerSort>('quality');
  let q = $state('');
  let url = $state('');
  let open = $state<Record<string, boolean>>({});
  let confirmDel = $state('');
  let fileInput: HTMLInputElement | undefined = $state();
  let sentinel: HTMLElement | undefined = $state();

  const sel = $derived(app.settings?.serverID ?? '');
  const connectedID = $derived(app.status.state === 'on' || app.status.state === 'switching' ? app.status.serverID : '');
  const fav = $derived(app.favorites);
  const groups = $derived.by(() => {
    let left = limit;
    return app.subs.map((sub) => {
      const all = app.servers.filter((x) => x.subID === sub.id);
      const list = sortServers(all.filter((x) => passes(x, filter, app.sortProbes, fav) && matches(x, q)), sort, app.sortProbes, fav);
      const shown = list.slice(0, Math.max(0, left));
      left -= shown.length;
      return { sub, list: shown, found: list.length, total: all.length };
    });
  });
  const found = $derived(groups.reduce((n, g) => n + g.found, 0));
  const shownCount = $derived(groups.reduce((n, g) => n + g.list.length, 0));
  const counts = $derived(countStates(app.servers, app.probes));

  $effect(() => { void q; void filter; void sort; limit = STEP; });
  $effect(() => {
    if (!sentinel) return;
    const io = new IntersectionObserver((e) => { if (e[0].isIntersecting) limit += STEP; }, { rootMargin: '600px' });
    io.observe(sentinel);
    return () => io.disconnect();
  });

  function pick(id: string) { void app.saveSettings({ serverID: id }); }
  function connectTo(id: string) { pick(id); void app.connect(id); }

  async function refresh() { app.subs = await api.ListSubscriptions(); await app.loadServers(); }
  async function added() { url = ''; app.adding = false; await refresh(); void app.probeAll(''); }
  async function add() {
    const r = await app.run('add', () => api.ImportText(url), 'Подписка добавлена');
    if (r !== undefined) await added();
  }
  async function paste() { url = (await api.readClipboard().catch(() => '')).trim(); }
  async function addImage(file: File | undefined | null) {
    if (!file || !file.type.startsWith('image/')) return;
    const dataURL = await new Promise<string>((res, rej) => { const fr = new FileReader(); fr.onload = () => res(String(fr.result)); fr.onerror = () => rej(fr.error); fr.readAsDataURL(file); });
    const r = await app.run('add', () => api.ImportImage(dataURL), 'QR-код прочитан, подписка добавлена');
    if (r !== undefined) await added();
  }
  function onPaste(e: ClipboardEvent) {
    const f = [...(e.clipboardData?.files ?? [])].find((x) => x.type.startsWith('image/'));
    if (f) { e.preventDefault(); void addImage(f); }
  }
  async function update(id: string) { await app.run(`u${id}`, () => api.UpdateSubscription(id), 'Подписка обновлена'); await refresh(); }
  async function remove(id: string) { await app.run(`d${id}`, () => api.RemoveSubscription(id)); confirmDel = ''; await refresh(); }
  const why = (x: Server) => { const p = app.probes[x.id]; return plain(x.unsupported || (p && p.state !== 'ok' ? p.reason : '')); };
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
      <form class="add card" onsubmit={(e) => { e.preventDefault(); void add(); }}
        ondragover={(e) => e.preventDefault()} ondrop={(e) => { e.preventDefault(); void addImage(e.dataTransfer?.files?.[0]); }}>
        <div class="add-row">
          <input class="field" bind:value={url} onpaste={onPaste} placeholder="Ссылка подписки или ключ vless://…" title="Ссылка подписки или ключи vless://, hysteria2://, trojan:// и другие" spellcheck="false" aria-label="Ссылка подписки" />
          <button type="button" class="btn ghost" onclick={paste}><Icon name="clipboard" size={16} />Из буфера</button>
          <button type="button" class="btn ghost" onclick={() => fileInput?.click()} title="Картинка с QR-кодом: выберите файл, перетащите сюда или вставьте Ctrl+V"><Icon name="qr" size={16} />QR-код</button>
          <button class="btn accent" disabled={!url.trim() || app.busy.add}>Добавить</button>
        </div>
        <p class="add-hint">QR-код можно перетащить сюда картинкой или вставить снимок экрана через Ctrl+V</p>
        <input type="file" accept="image/*" hidden bind:this={fileInput} onchange={(e) => { void addImage(e.currentTarget.files?.[0]); e.currentTarget.value = ''; }} />
      </form>
    {/if}

    <div class="tools">
      <label class="search">
        <Icon name="search" size={15} />
        <input bind:value={q} placeholder="Поиск" title="Страна, город, протокол или sing-box" aria-label="Поиск сервера" spellcheck="false" />
        {#if q}<button class="clr" onclick={() => (q = '')} aria-label="Очистить поиск"><Icon name="x" size={13} /></button>{/if}
      </label>
      <Segmented size="sm" value={filter} onchange={(v) => (filter = v)} label="Фильтр" options={[
        { value: 'all', label: 'Все' },
        { value: 'fav', label: `Избранные ${fav.size}` },
        { value: 'ok', label: `Работают ${counts.ok}` },
        { value: 'bad', label: `Сбои ${counts.bad}` },
      ]} />
      <label class="sortsel" title="Порядок">
        <Icon name="sort" size={15} />
        <select bind:value={sort} aria-label="Порядок серверов">
          <option value="quality">По проверке</option>
          <option value="speed">По скорости</option>
          <option value="name">По имени</option>
          <option value="country">По стране</option>
        </select>
      </label>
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
            <button class="btn ghost sm icon" title="Ещё" aria-label="Ещё о подписке {g.sub.name}" aria-expanded={!!open[g.sub.id]} onclick={() => (open = { ...open, [g.sub.id]: !open[g.sub.id] })}><span class="ic"><Icon name="more" size={18} stroke={2.6} /></span></button>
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

        {#if g.found === 0}
          <p class="empty">{g.total ? (q ? `По запросу «${q}» ничего нет.` : filter === 'fav' ? 'В избранном пусто: отметьте сервер звёздочкой.' : 'Под фильтр ничего не попало.') : 'Подписка не отдала серверов.'}</p>
        {:else if g.list.length}
          <ul class="list card">
            {#each g.list as x (x.id)}
              {@const p = app.probes[x.id]}
              {@const reason = why(x)}
              {@const isFav = fav.has(x.id)}
              {@const checking = !!app.busy[`p${x.id}`]}
              <li class:sel={sel === x.id} class:off={!!x.unsupported}>
                <button class="star" class:on={isFav} onclick={() => app.toggleFavorite(x.id)} aria-pressed={isFav}
                  aria-label="{isFav ? 'Убрать из избранного' : 'В избранное'}: {x.name}" title={isFav ? 'Убрать из избранного' : 'В избранное'}>
                  <Icon name="star" size={16} />
                </button>
                <button class="row" onclick={() => !x.unsupported && pick(x.id)} disabled={!!x.unsupported}>
                  <Flag code={x.country} size={24} />
                  <span class="name">
                    <span class="n-line"><b title={x.name}>{x.name}</b>{#if connectedID === x.id}<span class="now">сейчас</span>{/if}</span>
                    <small>{protoLine(x)}{#if p?.fragment}<span class="frag">{' · '}с фрагментацией</span>{/if}</small>
                    {#if reason}<span class="why">{reason}</span>{/if}
                    {#each x.notes ?? [] as n}<span class="note">{plain(n)}</span>{/each}
                  </span>
                  <span class="speed num">{#if p && (p.state === 'ok' || p.state === 'slow')}{kbps(p.kbps)}{/if}</span>
                  <span class="st">{#if checking}<span class="checking">Проверяем…</span>{:else}<ProbeState probe={p} unsupported={!!x.unsupported} />{/if}</span>
                </button>
                <span class="end">
                  {#if sel === x.id && connectedID !== x.id && !x.unsupported}
                    <button class="btn sm accent go" onclick={() => connectTo(x.id)}>Подключиться</button>
                  {:else if !x.unsupported}
                    <button class="btn ghost sm icon one" class:busy={checking} onclick={() => app.probeOne(x.id)} disabled={checking || app.probing}
                      title="Проверить этот сервер" aria-label="Проверить сервер {x.name}">
                      <span class="ic" class:spinning={checking}><Icon name="refresh" size={15} /></span>
                    </button>
                  {/if}
                </span>
              </li>
            {/each}
          </ul>
        {/if}
      </section>
    {/each}

    {#if shownCount < found}
      <p class="more-rows faint" bind:this={sentinel}>Показано {shownCount} из {found}…</p>
    {/if}
  </div>
</div>

<style>
  .h-act { display: flex; gap: 8px; }
  .spinning { display: inline-flex; animation: spin 1s linear infinite; }
  .add { padding: 6px; margin-bottom: 14px; border-radius: 22px; }
  .add-row { display: flex; gap: 4px; }
  .add input { border-radius: var(--r-pill); padding-left: 16px; min-width: 0; }
  .add-hint { margin: 6px 14px 4px; font-size: var(--t-xs); color: var(--text-3); }

  .tools { display: flex; align-items: center; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
  .search { flex: 1 1 160px; min-width: 140px; display: flex; align-items: center; gap: 8px; height: 32px; padding: 0 10px 0 12px; border-radius: var(--r-pill); background: var(--sunk); color: var(--text-3); }
  :global([data-theme='dark']) .search { box-shadow: inset 0 0 0 1px var(--line); }
  .search:focus-within { box-shadow: 0 0 0 2px var(--accent) !important; }
  .search input { flex: 1; min-width: 0; border: 0; background: none; outline: none; font-size: var(--t-sm); color: var(--text); user-select: text; }
  .search input::placeholder { color: var(--text-3); }
  .clr { border: 0; background: none; color: var(--text-3); cursor: pointer; display: grid; place-items: center; padding: 2px; border-radius: 50%; }
  .clr:hover { color: var(--text); }
  .sortsel { display: flex; align-items: center; gap: 4px; height: 32px; padding: 0 6px 0 10px; border-radius: var(--r-pill); color: var(--text-2); }
  .sortsel:hover { background: var(--state-hover); }
  .sortsel select { border: 0; background: transparent; font-size: var(--t-xs); color: var(--text-2); cursor: pointer; outline: none; }
  .sortsel select option { background: var(--raised); color: var(--text); }

  .auto { width: 100%; display: flex; align-items: center; gap: 14px; padding: 12px 18px 12px 12px; border: 0; text-align: left; cursor: pointer; color: var(--text); }
  .auto:hover { background: color-mix(in srgb, var(--surface), var(--text) 4%); }
  .a-ic { width: 36px; height: 36px; border-radius: 50%; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); flex: none; }
  .a-body { flex: 1; display: flex; flex-direction: column; }
  .a-body b { font-weight: 600; }
  .a-body small { color: var(--text-2); font-size: var(--t-xs); }
  .auto.sel { box-shadow: inset 0 0 0 1.5px var(--accent) !important; }
  .auto > :global(svg:last-child) { color: var(--accent); }

  .group { margin-top: 24px; }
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
  /* off-screen rows skip layout and paint */
  .list li { position: relative; display: grid; grid-template-columns: 30px minmax(0, 1fr) 44px; align-items: center; content-visibility: auto; contain-intrinsic-size: auto 58px; }
  .list li + li::before { content: ''; position: absolute; left: 70px; right: 12px; top: 0; height: 1px; background: var(--line); }
  .star { width: 30px; height: 30px; border: 0; background: none; border-radius: 50%; display: grid; place-items: center; cursor: pointer; color: var(--text-3); opacity: .55; }
  .star:hover, .star:focus-visible { opacity: 1; color: var(--text); }
  .star.on { color: var(--warn); opacity: 1; }
  .star.on :global(path) { fill: currentColor; }
  .row { width: 100%; min-width: 0; display: grid; grid-template-columns: 24px minmax(0, 1fr) 82px 118px; align-items: center; gap: 12px; padding: 10px 6px 10px 6px; border: 0; background: transparent; text-align: left; cursor: pointer; border-radius: 12px; color: var(--text); }
  .row:hover:not(:disabled) { background: var(--state-hover); }
  .row:disabled { cursor: default; }
  .name { min-width: 0; display: flex; flex-direction: column; }
  .n-line { display: flex; align-items: center; gap: 8px; min-width: 0; }
  /* plain block, not flex: text-overflow only works here */
  .n-line b { font-weight: 500; min-width: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .name small { font-size: var(--t-xs); color: var(--text-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .why { font-size: var(--t-xs); color: var(--text-2); line-height: 1.35; margin-top: 2px; overflow-wrap: anywhere; }
  .note { font-size: var(--t-xs); color: var(--text-3); line-height: 1.35; margin-top: 2px; }
  .note::before { content: 'i'; display: inline-grid; place-items: center; width: 12px; height: 12px; margin-right: 5px; border-radius: 50%; box-shadow: inset 0 0 0 1px currentColor; font: 600 8px/1 var(--font); vertical-align: 1px; }
  .frag { color: var(--warn); }
  .now { flex: none; font-size: 11px; font-weight: 600; color: var(--accent); background: var(--accent-soft); padding: 1px 8px; border-radius: var(--r-pill); }
  .speed { font-size: var(--t-xs); color: var(--text-2); text-align: right; white-space: nowrap; }
  .checking { font-size: var(--t-xs); color: var(--text-2); }
  .end { display: flex; justify-content: center; }
  .one { opacity: 0; color: var(--text-2); }
  li:hover .one, .one:focus-visible { opacity: 1; }
  .one:disabled { opacity: 0; }
  li:hover .one:disabled { opacity: .35; }
  .one.busy { opacity: 1 !important; }
  .off .name, .off :global(.flag) { opacity: .45; }
  .sel .row { background: var(--accent-soft); }
  .sel .row:hover { background: var(--accent-soft); }
  .go { position: absolute; right: 8px; top: 50%; transform: translateY(-50%); }
  .sel:has(.go) .st, .sel:has(.go) .speed { visibility: hidden; }
  .more-rows { text-align: center; font-size: var(--t-xs); padding: 14px; }
  @media (max-width: 900px) { .row { grid-template-columns: 24px minmax(0, 1fr) 74px 112px; gap: 10px; } }
</style>
