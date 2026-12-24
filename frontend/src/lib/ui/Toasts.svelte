<script lang="ts">
  import { app } from '../store.svelte';
  import Icon from './Icon.svelte';
</script>

<div class="toasts" aria-live="polite">
  {#each app.toasts as t (t.id)}
    <div class="toast {t.kind}">
      <Icon name={t.kind === 'error' ? 'alert' : t.kind === 'ok' ? 'check' : 'help'} size={16} />
      <span>{t.text}</span>
    </div>
  {/each}
</div>

<style>
  .toasts { position: fixed; right: 20px; bottom: 20px; display: flex; flex-direction: column; gap: 8px; z-index: 50; max-width: 380px; }
  .toast { display: flex; gap: 10px; align-items: flex-start; padding: 10px 14px; border-radius: var(--r-md); background: var(--raised); box-shadow: var(--shadow), 0 0 0 1px var(--line); font-size: var(--t-sm); animation: in .2s var(--ease); }
  .toast :global(svg) { flex: none; margin-top: 1px; }
  .error :global(svg) { color: var(--bad); }
  .ok :global(svg) { color: var(--ok); }
  @keyframes in { from { opacity: 0; transform: translateY(6px); } }
</style>
