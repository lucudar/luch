<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from './lib/store.svelte';
  import Sidebar from './lib/ui/Sidebar.svelte';
  import Toasts from './lib/ui/Toasts.svelte';
  import ImportDialog from './lib/ui/ImportDialog.svelte';
  import Home from './pages/Home.svelte';
  import Servers from './pages/Servers.svelte';
  import Routing from './pages/Routing.svelte';
  import Stats from './pages/Stats.svelte';
  import SettingsPage from './pages/Settings.svelte';
  import Logs from './pages/Logs.svelte';

  onMount(() => { void app.init(); });
  $effect(() => { document.documentElement.dataset.theme = app.dark ? 'dark' : 'light'; });
</script>

{#if app.fatal}
  <div class="fatal" role="alert">
    <span class="f-ic" aria-hidden="true">!</span>
    <h1>Нет связи с движком Луча</h1>
    <p>Окно открылось, но программа за ним не отвечает. Ненастоящий статус мы не показываем.</p>
    <p class="why">{app.fatal}</p>
    <button class="btn primary" onclick={() => location.reload()}>Попробовать ещё раз</button>
    <details class="more">
      <summary>Если повторяется</summary>
      <p>Закройте Луч через значок в трее и запустите <b>Luch.exe</b> снова. Если не помогло, пришлите файл из папки <b>data</b> рядом с программой.</p>
    </details>
  </div>
{:else}
  <div class="shell">
    <Sidebar />
    <main class="main">
      {#if app.ready}
        {#if app.page === 'home'}<Home />
        {:else if app.page === 'servers'}<Servers />
        {:else if app.page === 'routing'}<Routing />
        {:else if app.page === 'stats'}<Stats />
        {:else if app.page === 'logs'}<Logs />
        {:else}<SettingsPage />{/if}
      {/if}
    </main>
  </div>
  <ImportDialog />
{/if}
<Toasts />
{#if app.mock && !new URLSearchParams(location.search).has('nolabel')}<div class="mock" title="Интерфейс работает на тестовых данных">mock</div>{/if}

<style>
  .shell { display: flex; height: 100%; min-width: 760px; min-height: 520px; }
  .main { flex: 1; min-width: 0; min-height: 0; }
  .fatal { max-width: 460px; margin: 16vh auto 0; padding: 0 24px; display: flex; flex-direction: column; align-items: flex-start; gap: 12px; }
  .f-ic { width: 44px; height: 44px; border-radius: 50%; display: grid; place-items: center; background: var(--bad-soft); color: var(--bad); font-weight: 700; font-size: 20px; }
  .fatal h1 { font-size: var(--t-2xl); letter-spacing: -0.03em; margin: 4px 0 0; }
  .fatal p { color: var(--text-2); line-height: 1.5; margin: 0; }
  .fatal .why { color: var(--bad); font-size: var(--t-sm); }
  .mock { position: fixed; left: 70px; bottom: 6px; font: 500 10px/1 var(--mono); color: var(--text-3); opacity: .6; pointer-events: none; }
</style>
