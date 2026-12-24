<script lang="ts">
  import type { Probe } from '../types';
  import { probeLabel } from '../format';
  let { probe, unsupported = false }: { probe?: Probe; unsupported?: boolean } = $props();
  const state = $derived(unsupported ? 'unsupported' : probe?.state ?? 'unknown');
  const tone = $derived(({ ok: 'ok', slow: 'warn', frozen: 'bad', blocked: 'bad', down: 'bad', unknown: 'idle', unsupported: 'idle' } as Record<string, string>)[state]);
</script>

<span class="ps {tone}"><i class="dot {state}"></i>{state === 'unsupported' ? 'Не поддерживается' : probeLabel[probe?.state ?? 'unknown']}</span>

<style>
  .ps { display: inline-flex; align-items: center; gap: 7px; font-size: var(--t-xs); font-weight: 500; white-space: nowrap; }
  .ok { color: var(--ok); } .warn { color: var(--warn); } .bad { color: var(--bad); } .idle { color: var(--text-3); }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
  /* shape carries the state too, readable without colour */
  .dot.frozen { border-radius: 1.5px; }
  .dot.blocked { width: 9px; height: 2.5px; border-radius: 1px; }
  .dot.down, .dot.unknown, .dot.unsupported { background: transparent; box-shadow: inset 0 0 0 1.5px currentColor; }
</style>
