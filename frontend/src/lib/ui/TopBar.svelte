<script lang="ts">
  import { app, type Page } from '../store.svelte';
  import { stateTitle } from '../format';

  const items: { id: Page; label: string }[] = [
    { id: 'home', label: 'Главная' },
    { id: 'servers', label: 'Серверы' },
    { id: 'settings', label: 'Настройки' },
  ];
  const st = $derived(app.status);
  const tone = $derived(st.netBlocked ? 'bad' : ({ on: 'ok', connecting: 'warn', switching: 'warn', error: 'bad', off: 'idle' } as const)[st.state]);
  const word = $derived(st.netBlocked ? 'Сеть закрыта' : stateTitle[st.state]);
  const badSubs = $derived(app.subs.filter((s) => s.lastError).map((s) => s.name));
  const subNote = $derived(badSubs.length ? `${badSubs.length > 1 ? 'Подписки' : 'Подписка'} ${badSubs.map((n) => `«${n}»`).join(', ')} не ${badSubs.length > 1 ? 'обновились' : 'обновилась'}, работают прошлые серверы` : '');
</script>

<header class="top" data-status={st.state} data-tone={tone} data-word={word}>
  <div class="brand" aria-label="Луч">
    <svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="6" cy="18" r="3.2" fill="var(--accent)" />
      <path d="M9 15L20 4" stroke="var(--accent)" stroke-width="2.4" stroke-linecap="round" />
    </svg>
    <span>Луч</span>
  </div>

  <nav class="tabs" aria-label="Разделы">
    {#each items as it (it.id)}
      {@const note = it.id === 'servers' ? subNote : it.id === 'home' && app.page !== 'home' && (st.state === 'error' || st.netBlocked) ? word : ''}
      <button class:active={app.page === it.id} aria-current={app.page === it.id ? 'page' : undefined} onclick={() => app.go(it.id)}
        title={note || undefined}>
        {it.label}
        {#if note}<i class="dot" class:bad={it.id === 'home'} aria-hidden="true"></i><span class="sr">. {note}</span>{/if}
      </button>
    {/each}
  </nav>

  {#if app.page !== 'home'}
  <button class="state" onclick={() => app.go('home')} title="Состояние подключения" aria-label="Состояние: {word}">
    <span class="sd {tone}"></span><span class="w">{word}</span>
  </button>
  {/if}
</header>

<style>
  .top { height: 60px; flex: none; display: grid; grid-template-columns: 1fr auto 1fr; align-items: center; padding: 0 20px; }
  .brand { display: flex; align-items: center; gap: 9px; font-weight: 600; font-size: var(--t-lg); letter-spacing: -0.02em; }
  .tabs { display: flex; gap: 2px; padding: 3px; border-radius: var(--r-pill); background: var(--sunk); }
  :global([data-theme='dark']) .tabs { background: var(--surface); }
  .tabs button { position: relative; height: 32px; padding: 0 18px; border: 0; border-radius: var(--r-pill); background: transparent; color: var(--text-2); font-size: var(--t-sm); font-weight: 500; cursor: pointer; transition: background .15s var(--ease), color .15s; }
  .tabs button:hover { color: var(--text); }
  .tabs button.active { background: var(--raised); color: var(--text); box-shadow: 0 1px 3px rgba(0,0,0,.1); }
  :global([data-theme='dark']) .tabs button.active { background: var(--quiet); }
  .dot { position: absolute; top: 8px; right: 8px; width: 6px; height: 6px; border-radius: 50%; background: var(--warn); }
  .dot.bad { background: var(--bad); }
  .state { justify-self: end; display: flex; align-items: center; gap: 8px; height: 30px; padding: 0 12px 0 10px; border: 0; border-radius: var(--r-pill); background: transparent; color: var(--text-2); font-size: var(--t-xs); font-weight: 500; cursor: pointer; }
  .state:hover { background: var(--state-hover); color: var(--text); }
  .sd { width: 8px; height: 8px; border-radius: 50%; background: var(--idle); }
  .sd.ok { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }
  .sd.warn { background: var(--warn); animation: pulse 1.2s infinite; }
  .sd.bad { background: var(--bad); box-shadow: 0 0 0 3px var(--bad-soft); }
</style>
