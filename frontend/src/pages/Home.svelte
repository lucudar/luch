<script lang="ts">
  import { onDestroy } from 'svelte';
  import { app, api } from '../lib/store.svelte';
  import { STEPS, stepIndex, stateTitle, speed, bytes, duration, expiry, plain } from '../lib/format';
  import { advise, type ActionId } from '../lib/diagnose';
  import Icon from '../lib/ui/Icon.svelte';
  import Flag from '../lib/ui/Flag.svelte';
  import Onboarding from './Onboarding.svelte';

  let now = $state(Date.now() / 1000);
  const timer = setInterval(() => (now = Date.now() / 1000), 1000);
  onDestroy(() => clearInterval(timer));

  const st = $derived(app.status);
  const s = $derived(st.state);
  const blocked = $derived(!!st.netBlocked);
  const busy = $derived(s === 'connecting' || s === 'switching');
  const failed = $derived(s === 'error' || blocked);
  const idx = $derived(stepIndex(st.step));
  const sub = $derived(app.currentSub);
  const exp = $derived(sub ? expiry(sub.expiresAt, now) : null);
  const advice = $derived(advise(st, app.settings, !!sub?.supportURL));
  const auto = $derived(!app.settings?.serverID);
  const proxyMode = $derived(app.settings?.mode !== 'tun');

  // Best server by real probe, shown before connecting so "Авто" is not a black box.
  const best = $derived.by(() => {
    const ok = app.servers.filter((x) => !x.unsupported && app.probes[x.id]?.state === 'ok')
      .sort((a, b) => (app.probes[b.id]?.kbps ?? 0) - (app.probes[a.id]?.kbps ?? 0));
    return ok[0];
  });
  // In Auto mode nothing is promised before the engine picks: the pill says "Авто" until then.
  const shown = $derived(app.current ?? (auto ? undefined : app.serverById.get(app.settings?.serverID ?? '')));

  function stepState(i: number): 'done' | 'active' | 'fail' | 'idle' {
    const at = idx < 0 ? 0 : idx;
    if (i < at) return 'done';
    if (i > at) return 'idle';
    return failed ? 'fail' : 'active';
  }

  const title = $derived(
    blocked ? 'Интернет закрыт' : s === 'error' ? advice.title : `${stateTitle[s]}${busy ? '…' : ''}`,
  );
  const subtitle = $derived.by(() => {
    if (blocked) return '';
    if (s === 'on') return `${duration(now - st.since)} · ${proxyMode ? 'системный прокси' : 'TUN, все программы'}`;
    if (s === 'connecting') return idx >= 0 ? `Шаг ${idx + 1} из ${STEPS.length}: ${STEPS[idx].label.toLowerCase()}, ${STEPS[idx].hint}` : 'Готовим соединение';
    if (s === 'switching') return plain(st.error) || 'Сервер перестал пропускать трафик, переходим на другой.';
    if (s === 'error') return plain(st.error);
    return 'Нажмите, чтобы подключиться';
  });
  const btnLabel = $derived(({ off: 'Подключить', error: 'Повторить', connecting: 'Отменить', switching: 'Отключить', on: 'Отключить' } as const)[s]);

  const left = $derived(sub && sub.total ? Math.max(0, sub.total - sub.used) : 0);

  async function act(id: ActionId) {
    switch (id) {
      case 'retry': return app.connect();
      case 'auto': return app.connect('');
      case 'probe': await app.probeAll(''); return app.connect('');
      case 'servers': return app.go('servers');
      case 'subs': return app.go('servers');
      case 'logs': return app.go('settings', 'logs');
      case 'support': return sub?.supportURL && api.openURL(sub.supportURL);
      case 'updateSub': return sub && app.run('upd', () => api.UpdateSubscription(sub.id), 'Подписка обновлена');
      case 'updateCore': return app.run('core', () => api.UpdateCore(), 'Ядро обновлено');
      case 'useProxy': await app.saveSettings({ mode: 'proxy' }); return app.connect();
      case 'fragment': await app.saveSettings({ fragment: 'auto' }); return app.connect();
      case 'disconnect': return app.disconnect();
    }
  }
</script>

{#if app.subs.length === 0}
  <Onboarding />
{:else}
<div class="home" data-state={s} class:failed class:blocked>
  {#if blocked}
    <section class="banner" role="alert">
      <span class="b-ic"><Icon name="lock" size={20} /></span>
      <div class="b-body">
        <h2>Сайты не открываются: включён kill switch</h2>
        <p>VPN упал, и kill switch закрыл интернет, чтобы ничего не ушло мимо туннеля.{#if st.error}{' '}Причина: {plain(st.error)}{/if}</p>
      </div>
      <div class="b-actions">
        <button class="btn" onclick={() => app.disconnect()}>Отключить и открыть интернет</button>
        <button class="btn b-main" onclick={() => app.connect()} disabled={app.busy.connect}><Icon name="refresh" size={15} />Переподключиться</button>
      </div>
    </section>
  {/if}

  <div class="center">
    <button class="power" data-s={s} class:small={failed} onclick={() => app.toggle()} aria-label={btnLabel} title={btnLabel}>
      <svg class="ring" viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="48.5" pathLength="100" /></svg>
      <Icon name="power" size={failed ? 30 : 44} stroke={2} />
    </button>

    <h1 class:bad={failed}>{title}</h1>
    {#if subtitle}<p class="sub num">{subtitle}</p>{/if}
    {#if st.notice}<p class="notice"><Icon name="info" size={15} /><span>{plain(st.notice)}</span></p>{/if}

    {#if s === 'connecting' || failed}
      <ol class="steps" aria-label="Шаги подключения">
        {#each STEPS as stp, i (stp.id)}
          {@const ss = stepState(i)}
          <li class={ss} title={stp.hint}>
            <span class="mark">
              {#if ss === 'done'}<Icon name="check" size={11} stroke={2.6} />{:else if ss === 'fail'}<Icon name="x" size={11} stroke={2.6} />{:else if ss === 'active'}<i class="spin"></i>{/if}
            </span>
            <span class="lbl">{stp.label}</span>
          </li>
        {/each}
      </ol>
    {/if}

    {#if s === 'error' && !blocked}
      <div class="actions">
        {#each advice.actions as a (a.id)}
          <button class="btn {a.primary ? 'primary' : ''}" onclick={() => act(a.id)}>{a.label}</button>
        {/each}
      </div>
      <details class="more why">
        <summary>Почему так</summary>
        <p>{advice.hint}</p>
      </details>
      {#if sub?.announce}<p class="ann"><Icon name="megaphone" size={14} /><span>{sub.name}: {sub.announce}</span></p>{/if}
    {/if}

    <button class="pill" onclick={() => app.go('servers')} aria-label="Выбрать сервер">
      {#if shown}
        <Flag code={shown.country} size={22} />
        <span class="p-name">{shown.name}</span>
        <span class="p-mode">{auto ? 'Авто' : 'Вручную'}</span>
      {:else if auto}
        <span class="p-auto"><Icon name="zap" size={14} /></span>
        <span class="p-name">Авто</span>
        <span class="p-mode">{best ? 'лучший из проверенных' : 'серверы ещё не проверены'}</span>
      {:else}
        <span class="p-name">Сервер не выбран</span>
      {/if}
      <Icon name="chevron" size={15} />
    </button>
    {#if s === 'switching'}<button class="link" onclick={() => app.go('servers')}>Выбрать сервер вручную</button>{/if}
  </div>

  <footer class="quiet num">
    {#if s === 'on'}
      <span><Icon name="arrowdown" size={14} />{speed(st.down)}</span>
      <span><Icon name="arrowup" size={14} />{speed(st.up)}</span>
      <i class="sep"></i>
    {/if}
    {#if sub}
      <button class="q-sub" onclick={() => app.go('servers')}>
        {#if sub.lastError}<span class="warn"><Icon name="alert" size={14} />{sub.name}: не обновилась</span>
        {:else}
          <span>{sub.name}:</span>
          {#if sub.total}<span>осталось {bytes(left)} из {bytes(sub.total)}</span>{:else}<span>трафик без лимита</span>{/if}
          {#if sub.expiresAt}<span class:warn={exp?.soon}>· {exp?.over ? 'срок закончился' : `ещё ${exp?.text.replace(/^(остался|осталось) /, '')}`}</span>{/if}
        {/if}
      </button>
    {/if}
  </footer>
</div>
{/if}

<style>
  .home { height: 100%; display: flex; flex-direction: column; padding: 0 28px 14px; overflow-y: auto; }
  .center { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; padding: 12px 0 8px; min-height: 0; }

  .banner { flex: none; display: flex; align-items: center; gap: 14px; margin: 4px auto 0; width: 100%; max-width: 860px; padding: 14px 14px 14px 16px; border-radius: var(--r-md); background: var(--bad); color: #fff; }
  :global([data-theme='dark']) .banner { background: color-mix(in srgb, var(--bad), #000 52%); box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--bad), transparent 60%); }
  .b-ic { width: 38px; height: 38px; border-radius: 50%; background: rgba(255,255,255,.18); display: grid; place-items: center; flex: none; }
  .b-body { flex: 1; min-width: 0; }
  .banner h2 { margin: 0; font-size: var(--t-md); font-weight: 600; }
  .banner p { margin: 2px 0 0; font-size: var(--t-xs); opacity: .9; }
  .b-actions { display: flex; gap: 8px; flex: none; }
  .banner .btn { background: rgba(255,255,255,.16); color: #fff; }
  .banner .btn:hover { background: rgba(255,255,255,.24); }
  .banner .btn.b-main { background: #fff; color: #a3281b; }
  @media (max-width: 1000px) { .banner { flex-wrap: wrap; } .b-actions { width: 100%; padding-left: 52px; } }

  /* the one action */
  .power { --d: 168px; position: relative; width: var(--d); height: var(--d); flex: none; border: 0; border-radius: 50%; display: grid; place-items: center; cursor: pointer;
    background: var(--surface); color: var(--text); box-shadow: var(--shadow); transition: background .3s var(--ease), color .2s, box-shadow .3s var(--ease), width .25s var(--ease), height .25s var(--ease); }
  :global([data-theme='light']) .power { box-shadow: var(--shadow), 0 0 0 1px var(--line); }
  .power.small { --d: 104px; }
  .power[data-s='off'] { background: var(--raised); color: var(--accent); box-shadow: var(--shadow), 0 0 0 10px color-mix(in srgb, var(--accent), transparent 93%); }
  .power[data-s='off'] .ring circle { stroke: color-mix(in srgb, var(--accent), transparent 55%); stroke-width: 1.4; }
  .power[data-s='off']:hover { background: color-mix(in srgb, var(--raised), var(--accent) 8%); }
  .power:hover { color: var(--accent); }
  .power:active { transform: scale(.985); }
  .ring { position: absolute; inset: -9px; width: calc(100% + 18px); height: calc(100% + 18px); pointer-events: none; }
  .ring circle { fill: none; stroke: var(--line-strong); stroke-width: 1.2; }
  .power[data-s='connecting'] .ring, .power[data-s='switching'] .ring { animation: spin 1.4s linear infinite; }
  .power[data-s='connecting'] .ring circle { stroke: var(--accent); stroke-width: 2; stroke-dasharray: 22 78; stroke-linecap: round; }
  .power[data-s='switching'] .ring circle { stroke: var(--warn); stroke-width: 2; stroke-dasharray: 22 78; stroke-linecap: round; }
  .power[data-s='connecting'], .power[data-s='switching'] { color: var(--text-2); }
  .power[data-s='on'] { background: var(--accent); color: var(--accent-ink);
    box-shadow: 0 0 0 12px var(--accent-soft), 0 18px 60px color-mix(in srgb, var(--accent), transparent 62%); }
  .power[data-s='on'] .ring circle { stroke: transparent; }
  .power[data-s='on']:hover { background: color-mix(in srgb, var(--accent), #000 7%); color: var(--accent-ink); }
  .failed .power { color: var(--bad); }
  .failed .power .ring circle { stroke: color-mix(in srgb, var(--bad), transparent 45%); stroke-width: 1.6; }

  h1 { margin: 34px 0 0; font-size: var(--t-2xl); font-weight: 600; letter-spacing: -0.035em; line-height: 1.15; max-width: 22em; }
  .failed h1 { margin-top: 26px; font-size: 22px; }
  .sub { margin: 6px 0 0; color: var(--text-2); font-size: var(--t-md); max-width: 46em; }
  .notice { display: inline-flex; gap: 6px; align-items: flex-start; margin: 8px 0 0; color: var(--text-3); font-size: var(--t-xs); text-align: left; max-width: 520px; }
  .notice :global(svg) { flex: none; margin-top: 2px; color: var(--text-3); }

  .steps { list-style: none; display: flex; gap: 6px; margin: 20px 0 0; padding: 0; }
  .steps li { display: flex; align-items: center; gap: 6px; height: 28px; padding: 0 11px 0 7px; border-radius: var(--r-pill); font-size: var(--t-xs); color: var(--text-3); background: var(--sunk); }
  :global([data-theme='dark']) .steps li { background: var(--surface); }
  .mark { width: 16px; height: 16px; border-radius: 50%; display: grid; place-items: center; box-shadow: inset 0 0 0 1.5px var(--line-strong); color: #fff; flex: none; }
  .done { color: var(--text-2) !important; }
  .done .mark { background: var(--ok); box-shadow: none; color: var(--accent-ink); }
  .fail { color: var(--bad) !important; background: var(--bad-soft) !important; font-weight: 500; }
  .fail .mark { background: var(--bad); box-shadow: none; }
  .active { color: var(--text) !important; font-weight: 500; }
  .active .mark { box-shadow: none; }
  .spin { width: 12px; height: 12px; border-radius: 50%; border: 2px solid var(--accent); border-right-color: transparent; animation: spin .8s linear infinite; }

  .actions { display: flex; gap: 8px; justify-content: center; flex-wrap: wrap; margin-top: 20px; }
  .why { margin-top: 12px; max-width: 520px; }
  .why p { text-align: center; }
  .ann { display: flex; gap: 6px; align-items: center; margin: 12px 0 0; font-size: var(--t-xs); color: var(--text-2); }

  .pill { display: inline-flex; align-items: center; gap: 10px; height: 46px; margin-top: 26px; padding: 0 14px 0 12px; max-width: 100%; border: 0; border-radius: var(--r-pill); background: var(--surface); color: var(--text-3); cursor: pointer; transition: background .15s; }
  :global([data-theme='light']) .pill { box-shadow: 0 0 0 1px var(--line); }
  .pill:hover { background: color-mix(in srgb, var(--surface), var(--text) 5%); }
  .p-name { color: var(--text); font-weight: 500; font-size: var(--t-md); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .p-auto { width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); }
  .p-mode { color: var(--text-2); font-size: var(--t-xs); padding-left: 10px; margin-left: 2px; box-shadow: inset 1px 0 0 var(--line-strong); }
  .failed .pill { margin-top: 18px; height: 40px; }
  .link { margin-top: 10px; }

  .quiet { flex: none; display: flex; justify-content: center; align-items: center; gap: 16px; min-height: 28px; font-size: var(--t-xs); color: var(--text-2); }
  .quiet > span, .q-sub span { display: inline-flex; align-items: center; gap: 4px; }
  .q-sub { display: inline-flex; gap: 5px; border: 0; background: none; color: inherit; font: inherit; cursor: pointer; padding: 4px 6px; border-radius: var(--r-pill); }
  .q-sub:hover { color: var(--text); }
  .sep { width: 3px; height: 3px; border-radius: 50%; background: var(--text-3); opacity: .6; }
  .warn { color: var(--warn); }
</style>
