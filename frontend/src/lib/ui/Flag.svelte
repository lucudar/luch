<script lang="ts">
  // Round country flag from bundled SVGs (flag-icons, MIT; see lib/flags/NOTICE.md).
  // Windows has no emoji flags, so nothing here relies on the system font.
  const files = import.meta.glob('../flags/*.svg', { eager: true, query: '?url', import: 'default' }) as Record<string, string>;
  const byCode: Record<string, string> = {};
  for (const [path, url] of Object.entries(files)) byCode[path.slice(-6, -4)] = url;
  let { code = '', size = 20 }: { code?: string; size?: number } = $props();
  const cc = $derived((code || '').toLowerCase().replace(/^uk$/, 'gb'));
  const src = $derived(/^[a-z]{2}$/.test(cc) ? byCode[cc] : undefined);
</script>

{#if src}
  <img class="flag" {src} alt={cc.toUpperCase()} width={size} height={size} style:--s="{size}px" draggable="false" />
{:else if cc}
  <span class="flag letters" style:--s="{size}px" aria-label={cc.toUpperCase()}>{cc.toUpperCase()}</span>
{:else}
  <span class="flag letters" style:--s="{size}px" title="Страна не указана" aria-label="Страна не указана">
    <svg width={size * 0.6} height={size * 0.6} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M3.5 9h17 M3.5 15h17 M12 3c-3 3.5-3 14.5 0 18 M12 3c3 3.5 3 14.5 0 18" /></svg>
  </span>
{/if}

<style>
  .flag { width: var(--s); height: var(--s); border-radius: 50%; flex: none; display: inline-block; object-fit: cover; box-shadow: 0 0 0 1px var(--line); }
  .letters { display: inline-grid; place-items: center; background: var(--quiet); color: var(--text-2); font: 600 calc(var(--s) * 0.38) / 1 var(--font); letter-spacing: 0; }
</style>
