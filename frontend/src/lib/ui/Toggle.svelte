<script lang="ts">
  let { checked = false, onchange, label = '' }: { checked?: boolean; onchange?: (v: boolean) => void; label?: string } = $props();
</script>

<button class="toggle" class:on={checked} role="switch" aria-checked={checked} aria-label={label}
  onclick={() => onchange?.(!checked)}>
  <span></span>
</button>

<style>
  .toggle { width: 42px; height: 24px; border: 0; border-radius: 12px; background: color-mix(in srgb, var(--text-3), transparent 40%); padding: 0; cursor: pointer; position: relative; flex: none; transition: background .18s var(--ease); }
  .toggle span { position: absolute; top: 3px; left: 3px; background: #fff !important; width: 18px; height: 18px; border-radius: 50%; background: var(--raised); box-shadow: 0 1px 2px rgba(0,0,0,.2); transition: transform .18s var(--ease); }
  .toggle.on { background: var(--accent); }
  .toggle.on span { transform: translateX(18px); }
</style>
