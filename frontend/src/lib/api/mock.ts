// In-memory implementation of the App service. Every state from the contract can be
// reached: ?mock=empty|off|connecting|on|switching|error|blocked|notice  (&step=sub|server|core|net|check)
import type { Api, EventName } from './api';
import type {
  LogLine, Probe, ProbeState, RoutingProfile, Server, Settings, SiteCheck, Status, Subscription, UsageDay,
} from '../types';

const now = () => Math.floor(Date.now() / 1000);
const GB = 1024 ** 3;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

function srv(id: string, subID: string, name: string, country: string, protocol: string,
  transport: string, security: string, port = 443, unsupported = ''): Server {
  return { id, subID, name, country, protocol, transport, security, address: `${id}.example.net`, port, unsupported };
}

const SERVERS: Server[] = [
  srv('nl1', 's1', 'Нидерланды · Амстердам', 'NL', 'vless', 'tcp', 'reality'),
  srv('de1', 's1', 'Германия · Франкфурт', 'DE', 'vless', 'xhttp', 'reality'),
  srv('fi1', 's1', 'Финляндия · Хельсинки', 'FI', 'hysteria2', 'udp', 'tls', 8443),
  srv('se1', 's1', 'Швеция · Стокгольм', 'SE', 'vless', 'ws', 'tls'),
  srv('us1', 's1', 'США · Нью-Йорк', 'US', 'vmess', 'grpc', 'tls'),
  srv('kz1', 's1', 'Казахстан · Алматы', 'KZ', 'vless', 'tcp', 'reality'),
  srv('tr1', 's1', 'Турция · Стамбул', 'TR', 'trojan', 'tcp', 'tls'),
  srv('pl1', 's1', 'Польша · Варшава', 'PL', 'shadowsocks', 'tcp', 'none', 8388),
  { ...srv('jp1', 's1', 'Япония · Токио', 'JP', 'tuic', 'udp', 'tls'), core: 'singbox', notes: ['Проверка сертификата отключена в ссылке: сервер могут подменить'] },
  { ...srv('sg1', 's1', 'Сингапур · AnyTLS', 'SG', 'anytls', 'tcp', 'tls'), core: 'singbox' },
  { ...srv('at1', 's1', 'Австрия · Вена · запасной вход через CDN для мобильных операторов', 'AT', 'trojan', 'ws', 'tls'), notes: ['Сервер проверяется по отпечатку сертификата вместо CA и имени'] },
  // As the engine marks Hysteria 1 now (links/gates.go): closed with a reason until the second test bench passes.
  { ...srv('hk1', 's1', 'Гонконг · Hysteria', 'HK', 'hysteria', 'udp', 'tls', 36712), core: 'singbox', unsupported: 'Hysteria 1: поддержка временно отключена до проверки передачи больших пакетов' },
  srv('xx1', 's1', 'Резервный узел без страны для старых роутеров и приставок (медленный)', '', 'vless', 'ws', 'tls'),
  srv('br1', 's1', 'Бразилия · Сан-Паулу', 'BR', 'ssh', 'tcp', 'none', 22, 'Протокол SSH не поддерживается'),
  srv('lv1', 's2', 'Латвия · Рига', 'LV', 'vless', 'xhttp', 'reality'),
  srv('ee1', 's2', 'Эстония · Таллин', 'EE', 'vless', 'tcp', 'reality'),
];

const PROBES: Record<string, Omit<Probe, 'serverID' | 'at'>> = {
  nl1: { state: 'ok', connectMs: 48, firstByteMs: 112, bytes: 262144, kbps: 41200, reason: '' },
  de1: { state: 'ok', connectMs: 61, firstByteMs: 140, bytes: 262144, kbps: 35800, reason: '' },
  fi1: { state: 'slow', connectMs: 39, firstByteMs: 420, bytes: 262144, kbps: 1900, reason: 'Скорость ниже 3 Мбит/с' },
  se1: { state: 'frozen', connectMs: 55, firstByteMs: 160, bytes: 16384, kbps: 0, reason: 'Трафик замер после 16 КБ — похоже на блокировку ТСПУ' },
  us1: { state: 'blocked', connectMs: 0, firstByteMs: 0, bytes: 0, kbps: 0, reason: 'Соединение сброшено сразу после TLS ClientHello' },
  kz1: { state: 'down', connectMs: 0, firstByteMs: 0, bytes: 0, kbps: 0, reason: 'Сервер не отвечает (таймаут 5 с)' },
  tr1: { state: 'unknown', connectMs: 0, firstByteMs: 0, bytes: 0, kbps: 0, reason: '' },
  jp1: { state: 'ok', connectMs: 210, firstByteMs: 380, bytes: 262144, kbps: 12600, reason: '' },
  sg1: { state: 'ok', connectMs: 160, firstByteMs: 300, bytes: 262144, kbps: 22800, reason: '' },
  at1: { state: 'ok', connectMs: 70, firstByteMs: 150, bytes: 262144, kbps: 19700, reason: '' },
  xx1: { state: 'slow', connectMs: 90, firstByteMs: 700, bytes: 262144, kbps: 900, reason: 'Скорость ниже 3 Мбит/с, первый байт через 0,7 с: сервер перегружен или далеко' },
  pl1: { state: 'blocked', connectMs: 0, firstByteMs: 0, bytes: 0, kbps: 0, reason: 'Shadowsocks без маскировки распознаётся и режется' },
  lv1: { state: 'ok', connectMs: 52, firstByteMs: 131, bytes: 262144, kbps: 28400, reason: '' },
  ee1: { state: 'slow', connectMs: 70, firstByteMs: 610, bytes: 262144, kbps: 2400, reason: 'Скорость ниже 3 Мбит/с' },
};

const SUBS: Subscription[] = [
  {
    id: 's1', name: 'Мой VPN', url: 'https://sub.example.net/•••', userAgent: '', updateHours: 12,
    updatedAt: now() - 3 * 3600, used: Math.round(38.2 * GB), total: 100 * GB, expiresAt: now() + 12 * 86400,
    supportURL: 'https://t.me/example_support', webURL: 'https://example.net/cabinet',
    announce: 'Плановые работы 25 декабря с 03:00 до 04:00 МСК.', lastError: '',
    serverIDs: SERVERS.filter((s) => s.subID === 's1').map((s) => s.id),
  },
  {
    id: 's2', name: 'Резерв', url: 'https://backup.example.org/•••', userAgent: '', updateHours: 24,
    updatedAt: now() - 2 * 86400, used: Math.round(4.6 * GB), total: 0, expiresAt: now() + 2 * 86400,
    supportURL: '', webURL: '', announce: '',
    lastError: 'Не удалось обновить: сервер подписки ответил 403. Возможно, доступ закончился.',
    serverIDs: ['lv1', 'ee1'],
  },
];

const ROSCOM_RAW = {
  Name: 'roscomvpn', GlobalProxy: 'true', DomainStrategy: 'IPIfNonMatch', FakeDNS: 'false',
  RemoteDNSType: 'DoH', RemoteDNSDomain: 'https://cloudflare-dns.com/dns-query', RemoteDNSIP: '1.1.1.1',
  DomesticDNSType: 'DoU', DomesticDNSDomain: '', DomesticDNSIP: '77.88.8.8',
  DirectSites: ['geosite:category-ru', 'geosite:private', 'geosite:yandex', 'geosite:vk', 'geosite:category-gov-ru', 'geosite:steam'],
  DirectIp: ['geoip:private', 'geoip:direct'],
  ProxySites: ['geosite:youtube', 'geosite:telegram', 'geosite:discord', 'geosite:instagram', 'geosite:x', 'geosite:openai', 'geosite:category-ru-blocked'],
  ProxyIp: ['geoip:telegram'],
  BlockSites: ['geosite:category-ads-all', 'geosite:win-spy'],
  BlockIp: [],
};

const PROFILES: RoutingProfile[] = [
  { id: 'roscom', name: 'Россия: обход блокировок', sourceURL: 'https://github.com/hydraponique/roscomvpn-routing', raw: ROSCOM_RAW, builtIn: true },
  { id: 'all', name: 'Всё через VPN', sourceURL: '', builtIn: true,
    raw: { Name: 'all', GlobalProxy: 'true', DirectSites: ['geosite:private'], DirectIp: ['geoip:private'], ProxySites: [], ProxyIp: [], BlockSites: [], BlockIp: [] } },
];

const PROCESSES = ['Telegram.exe', 'chrome.exe', 'firefox.exe', 'browser.exe', 'Discord.exe', 'steam.exe',
  'qbittorrent.exe', 'Code.exe', 'Spotify.exe', 'obs64.exe', 'Battle.net.exe', 'zoom.exe'];

function logs(): LogLine[] {
  const t = now() - 600;
  const L = (dt: number, level: LogLine['level'], source: string, text: string): LogLine => ({ at: t + dt, level, source, text });
  return [
    L(0, 'info', 'app', 'Луч 0.3.0 запущен, Windows 11 23H2'),
    L(1, 'info', 'core', 'Xray 26.12.22 найден, подпись .dgst совпадает; sing-box 1.14.11 найден, контрольная сумма совпадает'),
    L(2, 'info', 'subs', 'Подписка «Мой VPN»: 14 серверов, 2 не поддерживаются (SSH, Hysteria 1)'),
    L(3, 'warn', 'subs', 'Подписка «Резерв»: ответ 403, оставлены серверы из прошлого обновления'),
    L(5, 'info', 'prober', 'Проверка 10 серверов: качаем 256 КБ через каждый'),
    L(9, 'info', 'prober', 'Нидерланды · Амстердам: ok, 41 Мбит/с, первый байт 112 мс'),
    L(10, 'warn', 'prober', 'Швеция · Стокгольм: трафик замер после 16 КБ'),
    L(11, 'warn', 'prober', 'США · Нью-Йорк: сброс после TLS ClientHello'),
    L(12, 'error', 'prober', 'Казахстан · Алматы: таймаут 5 с'),
    L(15, 'info', 'app', 'Авто: выбран Нидерланды · Амстердам (vless/reality)'),
    L(16, 'info', 'tun', 'TUN luch0 поднят, DNS 172.19.0.2, IPv6 заблокирован'),
    L(17, 'info', 'core', 'Xray слушает 127.0.0.1:•••• (SOCKS с паролем)'),
    L(18, 'info', 'app', 'Проверка трафика через туннель: ok'),
    L(240, 'debug', 'core', 'accepted tcp:www.youtube.com:443 [proxy]'),
    L(241, 'debug', 'core', 'accepted tcp:yandex.ru:443 [direct]'),
    L(242, 'debug', 'core', 'blocked tcp:mc.yandex.ru:443 [block: ads]'),
  ];
}

export function createMock(scenario: string): Api {
  const params = new URLSearchParams(location.search);
  const listeners = new Map<EventName, Set<(d: any) => void>>();
  const emit = (e: EventName, d: unknown) => listeners.get(e)?.forEach((cb) => cb(structuredClone(d)));

  let subs: Subscription[] = scenario === 'empty' ? [] : structuredClone(SUBS);
  let servers: Server[] = scenario === 'empty' ? [] : structuredClone(SERVERS);
  const probes = new Map<string, Probe>();
  if (scenario !== 'empty') {
    for (const [id, p] of Object.entries(PROBES)) probes.set(id, { serverID: id, at: now() - 900, ...p });
  }
  // ?many=600: a big subscription for performance runs (fast probes, frequent status with &fast).
  const many = +(params.get('many') || 0);
  if (many) {
    const cc = ['NL', 'DE', 'FI', 'SE', 'US', 'KZ', 'TR', 'PL', 'LV', 'EE', 'FR', 'GB'];
    const kinds = Object.keys(PROBES);
    for (let i = 0; i < many; i++) {
      const t = SERVERS[i % 8];
      const id = `m${i}`;
      const c = cc[i % cc.length];
      servers.push({ ...t, id, subID: 's1', country: c, name: `${c} ${String(i + 1).padStart(3, '0')} · ${t.name.split(' · ')[1]} · резервный узел провайдера` });
      const pr = PROBES[kinds[i % kinds.length]];
      probes.set(id, { serverID: id, at: now() - 900, ...pr, kbps: pr.kbps ? Math.round(pr.kbps * (0.4 + ((i * 37) % 100) / 100)) : 0 });
    }
    subs[0].serverIDs = servers.filter((x) => x.subID === 's1').map((x) => x.id);
  }
  let profiles = structuredClone(PROFILES);
  const logLines = scenario === 'empty' ? logs().slice(0, 2) : logs();
  let settings: Settings = {
    // Same as the UI shows: a fresh install is in proxy mode (&mode=tun switches, &mockSettings keeps TUN).
    mode: params.has('mockSettings') || params.get('mode') === 'tun' ? 'tun' : 'proxy', profileID: 'roscom', serverID: '',
    appRules: [{ process: 'Telegram.exe', action: 'proxy' }, { process: 'steam.exe', action: 'direct' }, { process: 'qbittorrent.exe', action: 'direct' }],
    killSwitch: scenario === 'blocked', autoStart: false, autoConnect: true, sendHWID: false,
    fingerprint: 'chrome', fragment: 'auto', theme: params.get('theme') || 'system',
    siteRules: [{ value: 'kinopoisk.ru', action: 'direct' }, { value: 'chatgpt.com', action: 'proxy' }, { value: 'doubleclick.net', action: 'block' }],
    favorites: ['de1', 'fi1'], hyUpMbps: 0, hyDownMbps: 0, runAsAdmin: false, handleLinks: true, notify: true,
  };
  let admin = params.get('admin') === '1';

  const base: Status = { state: 'off', serverID: '', since: 0, up: 0, down: 0, upTotal: 0, downTotal: 0, error: '', step: '', notice: '', needAdmin: false };
  const GEO_NOTICE = 'Геобазы ещё не загружены: часть российских сайтов может идти через VPN';
  let status: Status = { ...base };
  const step = params.get('step') || 'check';
  const ERRORS: Record<string, string> = {
    sub: 'Подписка не обновилась: сервер ответил 403',
    server: 'Ни один сервер не прошёл проверку: 3 заблокированы, 1 не отвечает',
    core: 'Ядро Xray завершилось с ошибкой: порт 10808 занят другой программой',
    net: 'Не удалось создать TUN-адаптер: нужны права администратора',
    check: 'Соединение есть, но трафик замирает после 16 КБ — так режет ТСПУ',
  };
  switch (scenario) {
    case 'on':
      status = { ...base, state: 'on', serverID: 'nl1', since: now() - 47 * 60, up: 182_000, down: 2_640_000, upTotal: 61 * 1024 ** 2, downTotal: Math.round(1.38 * GB), step: '' };
      break;
    case 'notice':
      status = { ...base, state: 'on', serverID: 'nl1', since: now() - 40, up: 96_000, down: 1_450_000, upTotal: 3 * 1024 ** 2, downTotal: 41 * 1024 ** 2, notice: GEO_NOTICE };
      break;
    case 'connecting':
      status = { ...base, state: 'connecting', serverID: 'nl1', step: 'core' };
      break;
    case 'switching':
      status = { ...base, state: 'switching', serverID: 'de1', since: now() - 47 * 60, upTotal: 61 * 1024 ** 2, downTotal: Math.round(1.38 * GB), step: 'check',
        error: 'Нидерланды · Амстердам: трафик замер после 16 КБ. Переходим на Германию (XHTTP).' };
      break;
    case 'blocked':
      status = { ...base, state: 'error', serverID: 'nl1', step: 'core', netBlocked: true,
        error: 'ядро Xray неожиданно завершилось (код 1).' };
      break;
    case 'needadmin':
      status = { ...base, needAdmin: true };
      break;
    case 'error':
      status = { ...base, state: 'error', serverID: step === 'sub' ? '' : 'se1', step,
        error: step === 'net' && admin ? 'Не удалось создать TUN-адаптер: Wintun занят другой программой (код 5)' : ERRORS[step] ?? ERRORS.check };
      break;
  }

  let ticker: ReturnType<typeof setInterval> | undefined;
  const tick = () => {
    if (status.state !== 'on') return;
    const down = Math.max(0, Math.round(status.down * (0.75 + Math.random() * 0.5)) || 1_200_000);
    const up = Math.max(0, Math.round(status.up * (0.75 + Math.random() * 0.5)) || 90_000);
    status = { ...status, up, down, upTotal: status.upTotal + up, downTotal: status.downTotal + down };
    emit('status', status);
  };
  if (!params.has('still')) ticker = setInterval(tick, params.has('fast') ? 50 : 1000);

  const setStatus = (s: Partial<Status>) => { status = { ...status, ...s }; emit('status', status); };
  const pushLog = (level: LogLine['level'], source: string, text: string) => {
    const l = { at: now(), level, source, text };
    logLines.push(l);
    emit('log', l);
  };
  const best = () => {
    const ok = [...probes.values()].filter((p) => p.state === 'ok').sort((a, b) => b.kbps - a.kbps);
    return ok[0]?.serverID ?? servers.find((s) => !s.unsupported)?.id ?? '';
  };

  let connectRun = 0;
  const api: Api = {
    async AddSubscription(url) {
      await wait(500);
      if (!/^(https?|happ|incy):\/\//i.test(url.trim())) throw new Error('Это не похоже на ссылку подписки');
      const id = `s${subs.length + 1}`;
      const added = SERVERS.filter((s) => s.subID === 's1').map((s) => ({ ...s, id: `${s.id}-${id}`, subID: id }));
      for (const s of added) { const p = PROBES[s.id.split('-')[0]]; if (p) probes.set(s.id, { serverID: s.id, at: now(), ...p }); }
      servers = [...servers, ...added];
      const sub: Subscription = { ...SUBS[0], id, name: subs.length ? `Подписка ${subs.length + 1}` : 'Мой VPN', updatedAt: now(), serverIDs: added.map((s) => s.id) };
      subs = [...subs, sub];
      emit('subscriptions', subs);
      pushLog('info', 'subs', `Подписка «${sub.name}» добавлена: ${added.length} серверов`);
      return structuredClone(sub);
    },
    async UpdateSubscription(id) {
      await wait(700);
      subs = subs.map((s) => (s.id === id ? { ...s, updatedAt: now(), lastError: s.id === 's2' ? s.lastError : '' } : s));
      emit('subscriptions', subs);
      const s = subs.find((x) => x.id === id);
      if (s?.lastError) throw new Error(s.lastError);
    },
    async RemoveSubscription(id) {
      subs = subs.filter((s) => s.id !== id);
      servers = servers.filter((s) => s.subID !== id);
      emit('subscriptions', subs);
    },
    async ListSubscriptions() { return structuredClone(subs); },
    async ListServers(subID) { return structuredClone(subID ? servers.filter((s) => s.subID === subID) : servers); },
    async ImportText(text) {
      const t = text.trim();
      if (!t) throw new Error('Буфер обмена пуст');
      if (/^(https?|happ|incy):\/\//i.test(t)) return api.AddSubscription(t);
      if (/^(vless|vmess|trojan|ss|hysteria2|hy2|tuic):\/\//im.test(t) || /^[A-Za-z0-9+/=\s]{40,}$/.test(t) || t.startsWith('{')) {
        return api.AddSubscription('https://imported.local/');
      }
      throw new Error('Не нашли в тексте ни ссылки подписки, ни ключей vless://, vmess://, trojan://');
    },
    async Connect(serverID) {
      if (settings.mode === 'tun' && !admin) { setStatus({ ...base, needAdmin: true }); return; }
      const run = ++connectRun;
      const target = serverID || best();
      const steps = ['sub', 'server', 'core', 'net', 'check'];
      setStatus({ ...base, state: 'connecting', serverID: target, step: steps[0], netBlocked: settings.killSwitch && status.netBlocked });
      for (const st of steps) {
        await wait(550);
        if (run !== connectRun) return;
        setStatus({ step: st });
      }
      await wait(500);
      if (run !== connectRun) return;
      const p = probes.get(target);
      if (p && (p.state === 'blocked' || p.state === 'down' || p.state === 'frozen')) {
        setStatus({ state: 'error', step: p.state === 'frozen' ? 'check' : 'server', error: p.reason || 'Сервер недоступен' });
        pushLog('error', 'app', p.reason);
        return;
      }
      setStatus({ state: 'on', netBlocked: false, step: '', notice: scenario === 'empty' ? GEO_NOTICE : '', since: now(), up: 120_000, down: 1_900_000, error: '' });
      pushLog('info', 'app', `Подключено: ${servers.find((s) => s.id === target)?.name ?? target}`);
    },
    async Disconnect() { connectRun++; setStatus({ ...base, netBlocked: false }); pushLog('info', 'app', 'Отключено, системные настройки сети восстановлены'); },
    async GetStatus() { return { ...status }; },
    async ProbeAll(subID) {
      const list = servers.filter((s) => (!subID || s.subID === subID) && !s.unsupported);
      for (const s of list) {
        await wait(many ? 4 : 260);
        const key = s.id.split('-')[0];
        const p: Probe = { serverID: s.id, at: now(), ...(PROBES[key] ?? { state: 'unknown' as ProbeState, connectMs: 0, firstByteMs: 0, bytes: 0, kbps: 0, reason: '' }) };
        if (p.state === 'unknown') Object.assign(p, { state: 'ok', connectMs: 88, firstByteMs: 190, bytes: 262144, kbps: 18300 });
        probes.set(s.id, p);
        emit('probe', p);
      }
      return list.map((s) => probes.get(s.id)!);
    },
    async IsAdmin() { return admin; },
    async RestartAsAdmin(serverID) {
      await wait(700);
      if (params.get('uac') === 'deny') throw new Error('Запрос прав отклонён');
      admin = true; // the "new elevated window" continues connecting
      setStatus({ needAdmin: false });
      void api.Connect(serverID);
    },
    async ProbeServer(id) {
      await wait(900);
      const key = id.split('-')[0];
      const p: Probe = { serverID: id, at: now(), ...(PROBES[key] ?? { state: 'ok' as ProbeState, connectMs: 80, firstByteMs: 170, bytes: 262144, kbps: 15000, reason: '' }) };
      probes.set(id, p);
      emit('probe', p);
      return p;
    },
    async CheckSites() {
      await wait(1100);
      const on = status.state === 'on';
      const S = (name: string, host: string, state: SiteCheck['state'], ms: number, reason = ''): SiteCheck => ({ name, host, state, ms, reason });
      return on ? [
        S('YouTube', 'www.youtube.com', 'ok', 180), S('Discord', 'discord.com', 'ok', 210), S('Telegram', 'web.telegram.org', 'ok', 95),
        S('Instagram', 'www.instagram.com', 'slow', 1450, 'Ответ дольше секунды'), S('ChatGPT', 'chatgpt.com', 'blocked', 0, 'Сайт не пускает из страны сервера'),
        S('X', 'x.com', 'ok', 240),
      ] : [
        S('YouTube', 'www.youtube.com', 'slow', 2600, 'Замедление'), S('Discord', 'discord.com', 'blocked', 0, 'Соединение сброшено'),
        S('Telegram', 'web.telegram.org', 'slow', 1900), S('Instagram', 'www.instagram.com', 'blocked', 0, 'Соединение сброшено'),
        S('ChatGPT', 'chatgpt.com', 'blocked', 0, 'Сайт не пускает из России'), S('X', 'x.com', 'blocked', 0, 'Соединение сброшено'),
      ];
    },
    async GetUsage(days) {
      const out: UsageDay[] = [];
      const d0 = new Date();
      for (let i = days - 1; i >= 0; i--) {
        const d = new Date(d0); d.setDate(d0.getDate() - i);
        const k = (d.getDate() * 7919) % 100;
        const down = scenario === 'empty' ? 0 : Math.round((0.3 + k / 40) * GB * (d.getDay() % 6 === 0 ? 1.8 : 1));
        out.push({ day: d.toISOString().slice(0, 10), up: Math.round(down * 0.06), down });
      }
      return out;
    },
    async ImportImage(dataURL) {
      await wait(600);
      if (!/^data:image\//.test(dataURL)) throw new Error('Это не картинка');
      if (params.get('qr') === 'none') throw new Error('На картинке не нашли QR-код');
      return api.AddSubscription('https://qr.example.net/');
    },
    async ConfirmImport(id, accept) {
      pushLog('info', 'app', `Ссылка из браузера ${id}: ${accept ? 'добавлена' : 'отклонена'}`);
      if (accept) await api.AddSubscription('https://from-browser.example.net/');
    },
    async GetProbes() { return [...probes.values()].map((p) => ({ ...p })); },
    async GetSettings() { return structuredClone(settings); },
    async SaveSettings(s) { settings = structuredClone(s); },
    async ListProfiles() { return structuredClone(profiles); },
    async ImportProfile(textOrURL) {
      await wait(400);
      const t = textOrURL.trim();
      let raw: any;
      if (t.startsWith('{')) { try { raw = JSON.parse(t); } catch { throw new Error('JSON профиля не читается'); } }
      else if (/^https?:\/\//.test(t) || /^(happ|incy):\/\/routing/.test(t)) raw = { ...ROSCOM_RAW, Name: 'Импортированный' };
      else throw new Error('Нужна ссылка на профиль или JSON в формате Happ/INCY');
      const p: RoutingProfile = { id: `p${profiles.length + 1}`, name: raw.Name || 'Без имени', sourceURL: /^https?:/.test(t) ? t : '', raw, builtIn: false };
      profiles = [...profiles, p];
      return structuredClone(p);
    },
    async ListProcesses() { return PROCESSES.map((name) => ({ name, path: `C:\\Program Files\\${name.replace('.exe', '')}\\${name}` })); },
    async CoreVersion() { return 'Xray 26.12.22'; },
    async CoreVersions() {
      return [
        { name: 'xray', version: '26.12.22', license: 'MPL-2.0', sourceURL: 'https://github.com/XTLS/Xray-core/tree/v26.12.22' },
        { name: 'singbox', version: params.get('singbox') ?? '1.14.11', license: 'GPL-3.0', sourceURL: 'https://github.com/SagerNet/sing-box/tree/v1.14.11' },
      ];
    },
    async UpdateCore() { await wait(900); return 'Xray 26.12.22'; },
    async GetLogs(n) { return structuredClone(logLines.slice(-n)); },
    async ExportDiagnostics() { await wait(1400); return 'C:\\Users\\user\\Desktop\\Luch-otchet-20261225-120000.txt'; },
    async GetReportProgress() { return { busy: true, text: 'Измеряем скорость и задержку…' }; },
    async RevealFile(_path: string) { /* No native shell in the browser mock. */ },

    on(event, cb) {
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event)!.add(cb);
      return () => listeners.get(event)?.delete(cb);
    },
    async readClipboard() {
      const forced = params.get('clip');
      if (forced !== null) return forced;
      try { return await navigator.clipboard.readText(); } catch { return 'https://sub.example.net/demo'; }
    },
    async writeClipboard(t) { try { await navigator.clipboard.writeText(t); } catch { /* ignore */ } },
    openURL(u) { window.open(u, '_blank'); },
  };
  if (scenario === 'import' || params.has('importReq')) {
    setTimeout(() => emit('import-request', { id: 'r1', kind: params.get('importReq') || 'subscription', host: 'sub.example.net' }), 400);
  }
  void ticker;
  return api;
}
