<script lang="ts">
  import { app } from '../lib/store.svelte';
  import Icon from '../lib/ui/Icon.svelte';
  let manual = $state(false);
  let text = $state('');
</script>

<div class="onb">
  <span class="mark" aria-hidden="true">
    <svg width="34" height="34" viewBox="0 0 24 24"><circle cx="6" cy="18" r="3.2" fill="currentColor" /><path d="M9 15L20 4" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" /></svg>
  </span>
  <h1>Добавьте подписку</h1>
  <p class="lead">Скопируйте ссылку от своего VPN-сервиса и нажмите кнопку. Луч проверит серверы и подключится к рабочему.</p>

  <button class="btn accent big" onclick={() => app.pasteAndConnect()} disabled={app.busy.import}>
    <span class="ic" class:spinning={app.busy.import}><Icon name={app.busy.import ? 'refresh' : 'clipboard'} size={18} /></span>
    {app.busy.import ? 'Читаем подписку…' : 'Вставить из буфера и подключиться'}
  </button>

  {#if manual}
    <div class="manual">
      <textarea class="field" bind:value={text} placeholder="Ссылка подписки или ключи vless://, по одному на строку" rows="3"></textarea>
      <div class="row">
        <button class="btn ghost" onclick={() => (manual = false)}>Отмена</button>
        <button class="btn primary" disabled={!text.trim() || app.busy.import} onclick={() => app.pasteAndConnect(text)}>Добавить и подключиться</button>
      </div>
    </div>
  {:else}
    <button class="link" onclick={() => (manual = true)}>Вставить вручную</button>
  {/if}

  <p class="foot"><Icon name="lock" size={13} />Ссылка хранится только на этом компьютере</p>
</div>

<style>
  .onb { height: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; padding: 0 24px 48px; }
  .mark { width: 76px; height: 76px; border-radius: 50%; display: grid; place-items: center; color: var(--accent); background: var(--accent-soft); margin-bottom: 26px; }
  h1 { font-size: 30px; line-height: 1.1; letter-spacing: -0.035em; font-weight: 600; margin: 0 0 10px; }
  .lead { color: var(--text-2); margin: 0 0 28px; font-size: var(--t-lg); line-height: 1.5; max-width: 34em; }
  .big { height: 50px; padding: 0 26px; font-size: var(--t-lg); font-weight: 600; gap: 10px; box-shadow: 0 10px 30px color-mix(in srgb, var(--accent), transparent 72%); }
  .spinning { display: inline-flex; animation: spin 1s linear infinite; }
  .link { margin-top: 16px; }
  .manual { margin-top: 18px; width: 100%; max-width: 460px; display: flex; flex-direction: column; gap: 10px; }
  .row { display: flex; gap: 8px; justify-content: flex-end; }
  .foot { position: relative; margin: 44px 0 0; display: inline-flex; align-items: center; gap: 6px; font-size: var(--t-xs); color: var(--text-3); }
</style>
