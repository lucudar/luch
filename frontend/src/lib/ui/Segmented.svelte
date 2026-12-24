<script lang="ts" generics="T extends string">
  let { value, options, onchange, size = 'md', label = '' }:
    { value: T; options: { value: T; label: string; tone?: string }[]; onchange: (v: T) => void; size?: 'sm' | 'md'; label?: string } = $props();
</script>

<div class="seg {size}" role="radiogroup" aria-label={label}>
  {#each options as o (o.value)}
    <button role="radio" aria-checked={value === o.value} class:active={value === o.value} data-tone={o.tone ?? ''}
      onclick={() => onchange(o.value)}>{o.label}</button>
  {/each}
</div>

<style>
  .seg { display: inline-flex; flex: none; background: var(--sunk); border-radius: var(--r-pill); padding: 3px; gap: 2px; }
  :global([data-theme='dark']) .seg { background: var(--sunk); box-shadow: inset 0 0 0 1px var(--line); }
  button { border: 0; background: transparent; padding: 0 14px; height: 30px; border-radius: var(--r-pill); font-size: var(--t-sm); color: var(--text-2); cursor: pointer; white-space: nowrap; }
  .sm button { height: 26px; padding: 0 11px; font-size: var(--t-xs); }
  button:hover { color: var(--text); }
  button.active { background: var(--raised); color: var(--text); box-shadow: 0 1px 3px rgba(0,0,0,.12); font-weight: 500; }
  button.active[data-tone='ok'] { color: var(--ok); }
  button.active[data-tone='bad'] { color: var(--bad); }
  button.active[data-tone='accent'] { color: var(--text); }
  :global([data-theme='dark']) button.active { background: var(--quiet); }
</style>
