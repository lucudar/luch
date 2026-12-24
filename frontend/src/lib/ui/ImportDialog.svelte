<script lang="ts">
  // A link opened in the browser (happ://, incy://, luch://). Nothing is added without a yes here.
  import { app } from '../store.svelte';
  import Icon from './Icon.svelte';
  const r = $derived(app.imports[0]);
  const what = $derived(({ subscription: 'подписку', server: 'сервер', profile: 'профиль маршрутов' } as Record<string, string>)[r?.kind ?? ''] ?? 'ссылку');
  let yes: HTMLButtonElement | undefined = $state();
  $effect(() => { if (r) yes?.focus(); });
</script>

{#if r}
  <div class="scrim">
    <div class="dlg card" role="dialog" aria-modal="true" aria-labelledby="imp-t" tabindex="-1"
      onkeydown={(e) => e.key === 'Escape' && app.answerImport(r, false)}>
      <span class="d-ic"><Icon name="download" size={20} /></span>
      <h2 id="imp-t">Добавить {what}?</h2>
      <p>Ссылку открыли в браузере. Адрес: <b class="host">{r.host || 'не указан'}</b></p>
      <p class="faint">Без вашего согласия Луч ничего не добавляет. Если вы не открывали такую ссылку, нажмите «Не добавлять».</p>
      <div class="row">
        <button class="btn" onclick={() => app.answerImport(r, false)}>Не добавлять</button>
        <button class="btn primary" bind:this={yes} onclick={() => app.answerImport(r, true)}>Добавить</button>
      </div>
      {#if app.imports.length > 1}<p class="more faint">Ещё ссылок: {app.imports.length - 1}</p>{/if}
    </div>
  </div>
{/if}

<style>
  .scrim { position: fixed; inset: 0; background: rgba(5, 6, 8, .45); display: grid; place-items: center; z-index: 40; }
  .dlg { width: min(420px, calc(100% - 48px)); padding: 24px; display: flex; flex-direction: column; gap: 8px; box-shadow: var(--shadow), 0 0 0 1px var(--line) !important; background: var(--raised); }
  .d-ic { width: 40px; height: 40px; border-radius: 50%; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); margin-bottom: 6px; }
  h2 { margin: 0; font-size: var(--t-xl); font-weight: 600; letter-spacing: -0.02em; }
  p { margin: 0; font-size: var(--t-sm); color: var(--text-2); line-height: 1.5; }
  .host { color: var(--text); font-weight: 600; overflow-wrap: anywhere; }
  .faint { font-size: var(--t-xs); color: var(--text-3); }
  .row { display: flex; justify-content: flex-end; gap: 8px; margin-top: 12px; }
  .more { text-align: right; }
</style>
