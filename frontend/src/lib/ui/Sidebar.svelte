<script lang="ts">
  import { app, type Page } from '../store.svelte';
  import { stateTitle } from '../format';
  import Icon from './Icon.svelte';

  const main: { id: Page; label: string; icon: string }[] = [
    { id: 'home', label: 'Главная', icon: 'power' },
    { id: 'servers', label: 'Серверы', icon: 'servers' },
    { id: 'routing', label: 'Маршруты', icon: 'route' },
    { id: 'stats', label: 'Трафик', icon: 'chart' },
  ];
  const extra: { id: Page; label: string; icon: string }[] = [
    { id: 'settings', label: 'Настройки', icon: 'settings' },
    { id: 'logs', label: 'Журнал', icon: 'log' },
  ];
  const st = $derived(app.status);
  const tone = $derived(st.netBlocked ? 'bad' : st.needAdmin ? 'warn' : ({ on: 'ok', connecting: 'warn', switching: 'warn', error: 'bad', off: 'idle' } as const)[st.state]);
  const word = $derived(st.netBlocked ? 'Сеть закрыта' : st.needAdmin ? 'Нужны права' : stateTitle[st.state]);
  const badSubs = $derived(app.subs.filter((s) => s.lastError).map((s) => s.name));
  const subNote = $derived(badSubs.length ? `${badSubs.length > 1 ? 'Подписки' : 'Подписка'} ${badSubs.map((n) => `«${n}»`).join(', ')} не ${badSubs.length > 1 ? 'обновились' : 'обновилась'}, работают прошлые серверы` : '');
  const note = (id: Page) => (id === 'servers' ? subNote : id === 'home' && app.page !== 'home' && (st.state === 'error' || st.netBlocked || st.needAdmin) ? word : '');
</script>

{#snippet item(it: { id: Page; label: string; icon: string })}
  {@const n = note(it.id)}
  <button class="it" class:active={app.page === it.id} aria-current={app.page === it.id ? 'page' : undefined}
    onclick={() => app.go(it.id)} title={n || undefined} data-nav={it.id}>
    <Icon name={it.icon} size={18} />
    <span class="lbl">{it.label}</span>
    {#if n}<i class="dot" class:bad={it.id === 'home'} aria-hidden="true"></i><span class="sr">. {n}</span>{/if}
  </button>
{/snippet}

<aside class="side" data-status={st.state} data-tone={tone} data-word={word}>
  <div class="brand" aria-label="Луч">
    <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="6" cy="18" r="3.2" fill="var(--accent)" />
      <path d="M9 15L20 4" stroke="var(--accent)" stroke-width="2.4" stroke-linecap="round" />
    </svg>
    <span>Луч</span>
  </div>

  <nav class="nav" aria-label="Разделы">
    {#each main as it (it.id)}{@render item(it)}{/each}
  </nav>
  <span class="grow"></span>
  <nav class="nav" aria-label="Служебное">
    {#each extra as it (it.id)}{@render item(it)}{/each}
  </nav>

  <button class="state" class:hidden={app.page === 'home'} onclick={() => app.go('home')} aria-label="Состояние: {word}. Открыть главную" tabindex={app.page === 'home' ? -1 : 0}>
    <span class="sd {tone}"></span>
    <span class="s-txt"><b>{word}</b>{#if st.state === 'on' && app.current}<small>{app.current.name}</small>{/if}</span>
  </button>
</aside>

<style>
  .side { width: 196px; flex: none; height: 100%; display: flex; flex-direction: column; padding: 18px 12px 12px; background: var(--side); box-shadow: inset -1px 0 0 var(--line); }
  .brand { display: flex; align-items: center; gap: 10px; height: 28px; padding: 0 10px; margin-bottom: 22px; font-weight: 600; font-size: var(--t-lg); letter-spacing: -0.02em; }
  .nav { display: flex; flex-direction: column; gap: 2px; }
  .grow { flex: 1; }
  .it { position: relative; display: flex; align-items: center; gap: 11px; height: 38px; padding: 0 12px; border: 0; border-radius: var(--r-sm); background: transparent; color: var(--text-2); font-size: var(--t-md); font-weight: 500; cursor: pointer; text-align: left; transition: background .12s, color .12s; }
  .it:hover { background: var(--state-hover); color: var(--text); }
  .it.active { background: var(--raised); color: var(--text); box-shadow: 0 0 0 1px var(--line), 0 1px 2px rgba(15, 18, 25, .05); }
  :global([data-theme='dark']) .it.active { background: var(--quiet); box-shadow: none; }
  .it.active :global(.icon) { color: var(--accent); }
  .dot { margin-left: auto; width: 6px; height: 6px; border-radius: 50%; background: var(--warn); }
  .dot.bad { background: var(--bad); }

  .state { margin-top: 12px; display: flex; align-items: center; gap: 10px; min-height: 48px; padding: 8px 12px; border: 0; border-radius: var(--r-sm); background: var(--state-hover); color: var(--text); cursor: pointer; text-align: left; }
  .state:hover { background: var(--state-press); }
  .state.hidden { visibility: hidden; }
  .s-txt { display: flex; flex-direction: column; min-width: 0; }
  .s-txt b { font-size: var(--t-xs); font-weight: 600; }
  .s-txt small { font-size: 11px; color: var(--text-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sd { width: 8px; height: 8px; border-radius: 50%; background: var(--idle); flex: none; }
  .sd.ok { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }
  .sd.warn { background: var(--warn); }
  .sd.bad { background: var(--bad); box-shadow: 0 0 0 3px var(--bad-soft); }
  @media (max-width: 900px) { .side { width: 176px; padding-left: 10px; padding-right: 10px; } }
</style>
