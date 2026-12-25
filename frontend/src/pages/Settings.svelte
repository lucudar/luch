<script lang="ts">
  import { app, api } from '../lib/store.svelte';
  import Icon from '../lib/ui/Icon.svelte';
  import Segmented from '../lib/ui/Segmented.svelte';
  import Toggle from '../lib/ui/Toggle.svelte';

  const s = $derived(app.settings);
  const fps = [
    { v: 'chrome', l: 'Chrome' }, { v: 'firefox', l: 'Firefox' }, { v: 'edge', l: 'Edge' }, { v: 'safari', l: 'Safari' },
    { v: 'ios', l: 'iOS' }, { v: 'android', l: 'Android' }, { v: 'randomized', l: 'Случайный' },
  ];
  const xray = $derived(app.cores.find((c) => c.name === 'xray'));
  const sb = $derived(app.cores.find((c) => c.name === 'singbox'));
  const lc = $derived(app.cores.find((c) => c.name === 'luch'));
  const xrayVer = $derived(xray?.version || app.coreVersion.replace(/^xray\s*/i, ''));
  const mbps = (v: string) => Math.max(0, Math.min(10000, Math.round(+v || 0)));
  async function updateCore() {
    const v = await app.run('core', () => api.UpdateCore());
    if (v !== undefined) { app.coreVersion = (await api.CoreVersion().catch(() => app.coreVersion)) || app.coreVersion; await app.loadCores(); app.toast('ok', 'Ядро обновлено, подпись проверена'); }
  }
</script>

<div class="page">
  <div class="wrap">
    <header class="page-head"><h1>Настройки</h1></header>

    {#if s}
      <h2 class="section-title">Подключение</h2>
      <div class="card group">
        <div class="row">
          <div class="txt">
            <b>Режим</b>
            <p>{s.mode === 'tun' ? 'Через VPN идут все программы, включая игры' : 'Через VPN идут браузеры и программы, которые слушают прокси Windows'}</p>
            <details class="more">
              <summary>Подробнее</summary>
              <p><b>Системный прокси</b> работает без прав администратора. Windows не умеет прокси с паролем, поэтому им может воспользоваться любая программа на этом компьютере. Правила для программ в этом режиме не работают.</p>
              <p><b>TUN</b> заворачивает в туннель весь трафик. Ему нужны права администратора: Луч предложит перезапуститься с ними, Windows спросит разрешение.</p>
            </details>
          </div>
          <Segmented value={s.mode} label="Режим" onchange={(v) => app.saveSettings({ mode: v })}
            options={[{ value: 'proxy', label: 'Прокси' }, { value: 'tun', label: 'TUN' }]} />
        </div>
        <div class="row">
          <div class="txt">
            <b>Всегда запускать от администратора</b>
            <p>Для TUN: Windows спросит один раз, дальше Луч стартует с правами сам{#if app.isAdmin !== undefined}. Сейчас {app.isAdmin ? 'права есть' : 'прав нет'}{/if}</p>
          </div>
          <Toggle label="Всегда запускать от администратора" checked={!!s.runAsAdmin} onchange={(v) => app.saveSettings({ runAsAdmin: v })} />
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
          <div class="txt">
            <b>Ядро</b><p>«Луч» держит одно ядро и адаптер TUN весь сеанс: сервер и правила меняются на ходу, без переподключения</p>
            <details class="more"><summary>Подробнее</summary><p>«Xray» — прежний способ: при каждой смене сервера или правил запускается новое ядро и заново создаётся адаптер. Протоколы и шифрование у обоих одинаковые (Xray). Если с «Луч» что-то не так, верните «Xray» и пришлите отчёт.</p></details>
          </div>
          <Segmented value={s.engine === 'luch' ? 'luch' : 'xray'} label="Ядро" onchange={(v) => app.saveSettings({ engine: v })}
            options={[{ value: 'luch', label: 'Луч' }, { value: 'xray', label: 'Xray' }]} />
        </div>
        <div class="row">
          <div class="txt"><b>Отпечаток TLS</b><p>Под какой браузер маскироваться, если подписка не задала свой</p></div>
          <select class="field fsel" value={s.fingerprint} onchange={(e) => app.saveSettings({ fingerprint: e.currentTarget.value })} aria-label="Отпечаток TLS">
            {#each fps as f}<option value={f.v}>{f.l}</option>{/each}
          </select>
        </div>

        <div class="row">
          <div class="txt">
            <b>Скорость для Hysteria</b>
            <p>Пусто или 0: авто. Указывайте реальную скорость своего интернета, завышенная замедляет</p>
            <details class="more"><summary>Подробнее</summary><p>Hysteria 2 в режиме «авто» подбирает скорость сама. Hysteria 1 берёт скорость из ссылки, а если её там нет, 20 Мбит/с на отдачу и 50 на загрузку.</p></details>
          </div>
          <div class="hy">
            <label><span>Загрузка</span><input class="field num" type="number" min="0" max="10000" inputmode="numeric" placeholder="авто"
              value={s.hyDownMbps || ''} onchange={(e) => app.saveSettings({ hyDownMbps: mbps(e.currentTarget.value) })} aria-label="Скорость загрузки Hysteria, Мбит/с" /></label>
            <label><span>Отдача</span><input class="field num" type="number" min="0" max="10000" inputmode="numeric" placeholder="авто"
              value={s.hyUpMbps || ''} onchange={(e) => app.saveSettings({ hyUpMbps: mbps(e.currentTarget.value) })} aria-label="Скорость отдачи Hysteria, Мбит/с" /></label>
            <span class="unit">Мбит/с</span>
          </div>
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
          <div class="txt"><b>Уведомления</b><p>Сообщать, когда Луч сам сменил сервер или потерял связь</p></div>
          <Toggle label="Уведомления" checked={!!s.notify} onchange={(v) => app.saveSettings({ notify: v })} />
        </div>
        <div class="row">
          <div class="txt"><b>Ссылки из браузера</b><p>Открывать в Луче ссылки luch://. Ссылки happ:// и incy:// тоже, но только если Happ и INCY не установлены: иначе они остаются за ними. Перед добавлением Луч всегда спросит</p></div>
          <Toggle label="Ссылки из браузера" checked={!!s.handleLinks} onchange={(v) => app.saveSettings({ handleLinks: v })} />
        </div>
        <div class="row">
          <div class="txt">
            <b>Ядра</b>
            <ul class="cores num">
              <li><span class="cn">Xray</span><span>{xrayVer || 'не найдено'}</span><span class="lic">{xray?.license || 'MPL-2.0'}</span></li>
              {#if lc}<li><span class="cn">luch-core</span><span class={{ faint: !lc.version }}>{lc.version || 'версия неизвестна'}</span><span class="lic">{lc.license}</span></li>{/if}
              <li><span class="cn">sing-box</span><span class:faint={!sb?.version}>{sb ? sb.version || 'не найдено' : 'версия неизвестна'}</span><span class="lic">{sb?.license || 'GPL-3.0'}</span></li>
            </ul>
            <p>Ядра работают отдельными программами. luch-core собран из исходников Luch, MPL-2.0, без внешней подписи.
              Подпись и контрольная сумма файлов Xray и sing-box проверяются, sing-box обновляется вместе с Лучом.
              sing-box распространяется по GPL-3.0{#if sb?.sourceURL}: <button class="link src" onclick={() => api.openURL(sb.sourceURL)}>исходники sing-box {sb.version}</button>{/if}.</p>
          </div>
          <button class="btn" onclick={updateCore} disabled={app.busy.core}><span class="ic" class:spinning={app.busy.core}><Icon name="download" size={16} /></span>{app.busy.core ? 'Обновляем…' : 'Обновить Xray'}</button>
        </div>
      </div>
    {/if}
  </div>
</div>

<style>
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
  .cores { list-style: none; margin: 6px 0 4px; padding: 0; display: flex; flex-direction: column; gap: 3px; font-size: var(--t-sm); }
  .cores li { display: grid; grid-template-columns: 72px auto auto; justify-content: start; gap: 10px; align-items: baseline; }
  .cn { color: var(--text); font-weight: 500; }
  .lic { font-size: 11px; color: var(--text-2); padding: 0 7px; border-radius: var(--r-pill); box-shadow: inset 0 0 0 1px var(--line-strong); }
  .src { font-size: inherit; text-decoration: underline; text-underline-offset: 2px; }
  .hy { display: flex; align-items: flex-end; gap: 8px; flex: none; }
  .hy label { display: flex; flex-direction: column; gap: 3px; font-size: 11px; color: var(--text-2); }
  .hy input { width: 84px; height: 34px; border-radius: var(--r-pill); text-align: center; }
  .unit { font-size: var(--t-xs); color: var(--text-2); padding-bottom: 8px; }
  .fsel { width: 150px; height: 34px; padding: 0 10px; border-radius: var(--r-pill); }
  .spinning { display: inline-flex; animation: spin 1s linear infinite; }
</style>
