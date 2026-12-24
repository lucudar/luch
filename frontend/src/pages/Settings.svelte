<script lang="ts">
  import { app, api } from '../lib/store.svelte';
  import Icon from '../lib/ui/Icon.svelte';
  import Segmented from '../lib/ui/Segmented.svelte';
  import Toggle from '../lib/ui/Toggle.svelte';
  import Routing from './Routing.svelte';
  import Logs from './Logs.svelte';

  const s = $derived(app.settings);
  const fps = [
    { v: 'chrome', l: 'Chrome' }, { v: 'firefox', l: 'Firefox' }, { v: 'edge', l: 'Edge' }, { v: 'safari', l: 'Safari' },
    { v: 'ios', l: 'iOS' }, { v: 'android', l: 'Android' }, { v: 'randomized', l: 'Случайный' },
  ];
  async function updateCore() {
    const v = await app.run('core', () => api.UpdateCore());
    if (v !== undefined) { app.coreVersion = (await api.CoreVersion().catch(() => app.coreVersion)) || app.coreVersion; app.toast('ok', 'Ядро обновлено, подпись проверена'); }
  }
</script>

<div class="page" class:logs-page={app.settingsTab === 'logs'}>
  <div class="wrap">
    <header class="page-head">
      <h1>Настройки</h1>
      <Segmented value={app.settingsTab} label="Раздел настроек" onchange={(v) => (app.settingsTab = v)}
        options={[{ value: 'main', label: 'Основные' }, { value: 'routing', label: 'Маршруты' }, { value: 'logs', label: 'Журнал' }]} />
    </header>

    {#if app.settingsTab === 'routing'}<Routing />
    {:else if app.settingsTab === 'logs'}<Logs />
    {:else if s}
      <h2 class="section-title">Подключение</h2>
      <div class="card group">
        <div class="row">
          <div class="txt">
            <b>Режим</b>
            <p>{s.mode === 'tun' ? 'Через VPN идут все программы, включая игры' : 'Через VPN идут браузеры и программы, которые слушают прокси Windows'}</p>
            <details class="more">
              <summary>Подробнее</summary>
              <p><b>Системный прокси</b> работает без прав администратора. Windows не умеет прокси с паролем, поэтому им может воспользоваться любая программа на этом компьютере. Правила для программ в этом режиме не работают.</p>
              <p><b>TUN</b> заворачивает в туннель весь трафик. При первом подключении Windows один раз спросит права администратора.</p>
            </details>
          </div>
          <Segmented value={s.mode} label="Режим" onchange={(v) => app.saveSettings({ mode: v })}
            options={[{ value: 'proxy', label: 'Прокси' }, { value: 'tun', label: 'TUN' }]} />
        </div>
        <div class="row">
          <div class="txt"><b>Подключаться при запуске</b><p>К последнему рабочему серверу</p></div>
          <Toggle label="Подключаться при запуске" checked={s.autoConnect} onchange={(v) => app.saveSettings({ autoConnect: v })} />
        </div>
        <div class="row">
          <div class="txt"><b>Запускать вместе с Windows</b><p>Свёрнутым в трей</p></div>
          <Toggle label="Запускать вместе с Windows" checked={s.autoStart} onchange={(v) => app.saveSettings({ autoStart: v })} />
        </div>
      </div>

      <h2 class="section-title">Защита</h2>
      <div class="card group">
        <div class="row">
          <div class="txt">
            <b>Kill switch</b>
            <p>Закрывает интернет, если VPN упал, чтобы ничего не ушло мимо туннеля</p>
            <p class="limit"><Icon name="alert" size={14} />Если закроется или упадёт само приложение, интернет откроется</p>
            <details class="more">
              <summary>Подробнее</summary>
              <p>Обычное «Отключить» всегда открывает сеть. Держать сеть закрытой может только работающий Луч, поэтому при его падении защита пропадает. При следующем запуске Луч уберёт оставшиеся настройки.</p>
            </details>
          </div>
          <Toggle label="Kill switch" checked={s.killSwitch} onchange={(v) => app.saveSettings({ killSwitch: v })} />
        </div>
        <div class="row">
          <div class="txt"><b>Отправлять ID устройства (HWID)</b><p>Только если сервис без него не отдаёт серверы</p></div>
          <Toggle label="Отправлять HWID" checked={s.sendHWID} onchange={(v) => app.saveSettings({ sendHWID: v })} />
        </div>
      </div>

      <h2 class="section-title">Обход блокировок</h2>
      <div class="card group">
        <div class="row">
          <div class="txt">
            <b>Фрагментация TLS</b><p>«Авто» включает её, только когда сервер без неё замирает</p>
            <details class="more"><summary>Подробнее</summary><p>Первый пакет соединения режется на части, и фильтр не может прочитать имя сайта.</p></details>
          </div>
          <Segmented value={s.fragment} label="Фрагментация" onchange={(v) => app.saveSettings({ fragment: v })}
            options={[{ value: 'off', label: 'Выкл' }, { value: 'auto', label: 'Авто' }, { value: 'on', label: 'Вкл' }]} />
        </div>
        <div class="row">
          <div class="txt"><b>Отпечаток TLS</b><p>Под какой браузер маскироваться, если подписка не задала свой</p></div>
          <select class="field sel" value={s.fingerprint} onchange={(e) => app.saveSettings({ fingerprint: e.currentTarget.value })} aria-label="Отпечаток TLS">
            {#each fps as f}<option value={f.v}>{f.l}</option>{/each}
          </select>
        </div>
      </div>

      <h2 class="section-title">Приложение</h2>
      <div class="card group">
        <div class="row">
          <div class="txt"><b>Тема</b></div>
          <Segmented value={s.theme || 'system'} label="Тема" onchange={(v) => app.saveSettings({ theme: v })}
            options={[{ value: 'system', label: 'Как в Windows' }, { value: 'light', label: 'Светлая' }, { value: 'dark', label: 'Тёмная' }]} />
        </div>
        <div class="row">
          <div class="txt"><b>Ядро</b><p class="num">{app.coreVersion || 'не найдено'}, подпись файла проверяется</p></div>
          <button class="btn" onclick={updateCore} disabled={app.busy.core}><span class="ic" class:spinning={app.busy.core}><Icon name="download" size={16} /></span>{app.busy.core ? 'Обновляем…' : 'Обновить'}</button>
        </div>
      </div>
    {/if}
  </div>
</div>

<style>
  .logs-page { display: flex; flex-direction: column; overflow: hidden; }
  .logs-page .wrap { width: 100%; flex: 1; min-height: 0; display: flex; flex-direction: column; }
  .page-head h1 { flex: none; }
  .group { padding: 0 18px; }
  .row { display: flex; align-items: center; justify-content: space-between; gap: 28px; padding: 14px 0; }
  .row + .row { box-shadow: inset 0 1px 0 var(--line); }
  .txt { min-width: 0; max-width: 56ch; }
  .txt b { font-weight: 500; }
  .txt p { margin: 2px 0 0; font-size: var(--t-sm); color: var(--text-2); }
  .txt details { margin-top: 4px; }
  .txt details p { font-size: var(--t-xs); }
  .limit { display: flex; gap: 6px; align-items: center; color: var(--warn) !important; font-size: var(--t-xs) !important; margin-top: 4px !important; }
  .limit :global(svg) { flex: none; }
  .sel { width: 150px; height: 34px; padding: 0 10px; border-radius: var(--r-pill); }
  .spinning { display: inline-flex; animation: spin 1s linear infinite; }
</style>
