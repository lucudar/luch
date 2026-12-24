<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from '../lib/store.svelte';
  import { bytes, speed, expiry, duration } from '../lib/format';
  import { totals, lastDays, dayLabel } from '../lib/usage';
  import Segmented from '../lib/ui/Segmented.svelte';
  import Icon from '../lib/ui/Icon.svelte';

  let range = $state<'7' | '30'>('30');
  onMount(() => { void app.loadUsage(30); });

  const st = $derived(app.status);
  const on = $derived(st.state === 'on');
  const tot = $derived(totals(app.usage));
  const bars = $derived(lastDays(app.usage, +range));
  const max = $derived(Math.max(1, ...bars.map((d) => d.up + d.down)));
  const peak = $derived(Math.max(1, ...app.speeds.map((x) => x.down)));
  const spark = $derived(app.speeds.length > 1
    ? app.speeds.map((x, i) => `${(i / (app.speeds.length - 1)) * 100},${30 - (x.down / peak) * 28}`).join(' ')
    : '');
  let hover = $state(-1);
  const hv = $derived(hover >= 0 ? bars[hover] : undefined);
</script>

<div class="page">
  <div class="wrap">
    <header class="page-head">
      <h1>Трафик</h1>
      <Segmented size="sm" value={range} label="Период" onchange={(v) => (range = v)} options={[{ value: '7', label: '7 дней' }, { value: '30', label: '30 дней' }]} />
    </header>

    <div class="tiles">
      <section class="tile card now">
        <h2>Сейчас</h2>
        {#if on}
          <p class="big num"><Icon name="arrowdown" size={16} />{speed(st.down)}</p>
          <p class="small num"><Icon name="arrowup" size={13} />{speed(st.up)} · за сеанс {bytes(st.downTotal + st.upTotal)}</p>
          {#if spark}<svg class="spark" viewBox="0 0 100 32" preserveAspectRatio="none" aria-hidden="true"><polyline points={spark} /></svg>{/if}
        {:else}
          <p class="big muted">Не подключено</p>
          <p class="small">Скорость появится после подключения</p>
        {/if}
      </section>
      <section class="tile card"><h2>Сегодня</h2><p class="big num">{bytes(tot.today)}</p></section>
      <section class="tile card"><h2>7 дней</h2><p class="big num">{bytes(tot.week)}</p></section>
      <section class="tile card"><h2>30 дней</h2><p class="big num">{bytes(tot.month)}</p></section>
    </div>

    <section class="chart card">
      <div class="c-head">
        <h2>По дням</h2>
        <p class="c-val num">
          {#if hv}{dayLabel(hv.day)}: <b>{bytes(hv.down)}</b> загрузка, <b>{bytes(hv.up)}</b> отдача
          {:else}<span class="lg d"></span>загрузка <span class="lg u"></span>отдача{/if}
        </p>
      </div>
      <div class="bars" role="img" aria-label="Трафик по дням за {range} дней, всего {bytes(+range === 7 ? tot.week : tot.month)}" onmouseleave={() => (hover = -1)}>
        {#each bars as d, i (d.day)}
          <button class="bar" class:hl={hover === i} onmouseenter={() => (hover = i)} onfocus={() => (hover = i)} tabindex="-1" aria-hidden="true">
            <span class="b-up" style:height="{(d.up / max) * 100}%"></span>
            <span class="b-down" style:height="{(d.down / max) * 100}%"></span>
          </button>
        {/each}
      </div>
      <div class="axis num"><span>{dayLabel(bars[0]?.day ?? '')}</span><span>до {bytes(max)} в день</span><span>сегодня</span></div>
    </section>

    {#if app.subs.length}
      <h2 class="section-title">Подписки</h2>
      <div class="card subs">
        {#each app.subs as s (s.id)}
          {@const e = expiry(s.expiresAt)}
          <div class="sub">
            <div class="s-top"><b>{s.name}</b><span class="num">{#if s.total}{bytes(s.used)} из {bytes(s.total)}{:else}{bytes(s.used)}, без лимита{/if} · <span class:warn={e.soon}>{e.text}</span></span></div>
            {#if s.total}<div class="meter" role="meter" aria-valuemin="0" aria-valuemax="100" aria-valuenow={Math.round((s.used / s.total) * 100)} aria-label="Израсходовано {s.name}"><i style:width="{Math.min(100, (s.used / s.total) * 100)}%" class:warn={s.used / s.total > 0.9}></i></div>{/if}
          </div>
        {/each}
      </div>
    {/if}
    <p class="foot"><Icon name="lock" size={13} />Считается на этом компьютере и никуда не отправляется{#if on}. Подключено {duration(Date.now() / 1000 - st.since)}{/if}</p>
  </div>
</div>

<style>
  .tiles { display: grid; grid-template-columns: 1.5fr 1fr 1fr 1fr; gap: 10px; }
  .tile { padding: 14px 16px; min-width: 0; position: relative; overflow: hidden; }
  .tile h2, .c-head h2 { margin: 0; font-size: var(--t-xs); font-weight: 500; color: var(--text-2); }
  .big { margin: 6px 0 0; font-size: var(--t-xl); font-weight: 600; letter-spacing: -0.02em; display: flex; align-items: center; gap: 4px; white-space: nowrap; }
  .small { margin: 2px 0 0; font-size: var(--t-xs); color: var(--text-2); display: flex; align-items: center; gap: 3px; position: relative; }
  .now .big :global(svg) { color: var(--accent); }
  .spark { position: absolute; left: 0; right: 0; bottom: 0; width: 100%; height: 34px; opacity: .5; }
  .spark polyline { fill: none; stroke: var(--accent); stroke-width: 1.5; vector-effect: non-scaling-stroke; }

  .chart { margin-top: 10px; padding: 14px 16px 10px; }
  .c-head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; }
  .c-val { margin: 0; font-size: var(--t-xs); color: var(--text-2); display: flex; align-items: center; gap: 6px; }
  .c-val b { color: var(--text); font-weight: 600; }
  .lg { width: 8px; height: 8px; border-radius: 2px; display: inline-block; }
  .lg.d { background: var(--accent); } .lg.u { background: color-mix(in srgb, var(--accent), var(--bg) 55%); margin-left: 6px; }
  .bars { display: flex; align-items: flex-end; gap: 3px; height: 150px; margin-top: 12px; }
  .bar { flex: 1; height: 100%; min-width: 0; display: flex; flex-direction: column-reverse; justify-content: flex-start; border: 0; padding: 0; background: none; cursor: default; border-radius: 3px; }
  .bar:hover, .bar.hl { background: var(--state-hover); }
  .b-down { background: var(--accent); border-radius: 3px 3px 0 0; min-height: 1px; }
  .b-up { background: color-mix(in srgb, var(--accent), var(--bg) 55%); }
  .axis { display: flex; justify-content: space-between; margin-top: 6px; font-size: 11px; color: var(--text-2); }

  .subs { padding: 4px 16px; }
  .sub { padding: 12px 0; }
  .sub + .sub { box-shadow: inset 0 1px 0 var(--line); }
  .s-top { display: flex; justify-content: space-between; gap: 12px; font-size: var(--t-sm); }
  .s-top b { font-weight: 500; }
  .s-top span { color: var(--text-2); font-size: var(--t-xs); }
  .meter { margin-top: 8px; height: 6px; border-radius: 3px; background: var(--sunk); overflow: hidden; }
  .meter i { display: block; height: 100%; background: var(--accent); border-radius: 3px; }
  .meter i.warn { background: var(--warn); }
  .warn { color: var(--warn); }
  .foot { display: flex; align-items: center; gap: 6px; font-size: var(--t-xs); color: var(--text-3); margin: 12px 4px 0; }
  @media (max-width: 900px) { .tiles { grid-template-columns: 1fr 1fr; } }
</style>
