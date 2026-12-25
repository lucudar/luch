<script lang="ts">
  import { onDestroy } from 'svelte';
  import { app, api } from './store.svelte';
  import Icon from './ui/Icon.svelte';

  let { compact = false }: { compact?: boolean } = $props();
  let timer: ReturnType<typeof setInterval> | undefined;
  onDestroy(() => clearInterval(timer));

  async function collect() {
    if (app.busy.diag) return;
    app.reportPath = '';
    app.reportProgress = 'Измеряем скорость и задержку…';
    timer = setInterval(() => {
      void api.GetReportProgress().then((p) => { if (p.busy && app.busy.diag) app.reportProgress = p.text; }).catch(() => {});
    }, 750);
    try {
      const result = await app.run('diag', () => api.ExportDiagnostics());
      if (result) app.reportPath = result;
    } finally {
      clearInterval(timer);
      app.reportProgress = '';
    }
  }
</script>

<div class={['report', { compact }]}>
  <button class={['btn sm', compact ? 'ghost' : 'primary']}
    onclick={collect} disabled={app.busy.diag}>
    <Icon name="download" size={14} />
    {app.busy.diag ? 'Собираем отчёт…' : 'Собрать отчёт для разработчика'}
  </button>
  {#if app.busy.diag}
    <p role="status">{app.reportProgress || 'Собираем отчёт…'} Обычно до 45 секунд. До 50 МБ трафика.</p>
  {:else if app.reportPath}
    <p role="status">Файл сохранён: <span class="path">{app.reportPath}</span>
      <button class="btn ghost sm" onclick={() => app.run('reveal', () => api.RevealFile(app.reportPath))}>Открыть папку</button>
    </p>
  {/if}
</div>

<style>
  .report { display: flex; align-items: flex-start; gap: 8px; flex-wrap: wrap; }
  .report p { margin: 0; color: var(--text-2); font-size: var(--t-xs); line-height: 1.6; }
  .report .path { user-select: text; overflow-wrap: anywhere; }
  .compact { justify-content: center; }
</style>
