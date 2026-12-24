import { api, isMock } from './api';
import { splitLogLine } from './format';
import type {
  LogLine, Probe, ProcessInfo, RoutingProfile, Server, Settings, Status, Subscription,
} from './types';

export type Page = 'home' | 'servers' | 'settings';
export type SettingsTab = 'main' | 'routing' | 'logs';
// Old page names (v1 had six sections) still open the right place.
const PAGE_ALIAS: Record<string, [Page, SettingsTab?]> = {
  home: ['home'], servers: ['servers'], subs: ['servers'], settings: ['settings', 'main'],
  routing: ['settings', 'routing'], logs: ['settings', 'logs'],
};

/** Settings of a fresh install, as in app/internal/store.Defaults(). The mock starts from these. */
export const FRESH_DEFAULTS = { mode: 'proxy', autoConnect: false, killSwitch: false, fragment: 'auto', fingerprint: 'chrome', sendHWID: false, autoStart: false } as const;

export interface Toast { id: number; kind: 'ok' | 'error' | 'info'; text: string }

const errText = (e: unknown) => (e instanceof Error ? e.message : typeof e === 'string' ? e : 'Неизвестная ошибка');

/** Level of a plain log line. Xray tags its lines ([Warning], [Error]); "deprecated" notes are
 *  warnings even when the text mentions "errors" (Xray's package is called common/errors). */
export function guessLevel(t: string): LogLine['level'] {
  if (/\[(warning|warn)\]|deprecated|предупр/i.test(t)) return 'warn';
  if (/\[error\]|\berror:|ошибк|не удалось|не удался|не скачал|failed|panic/i.test(t)) return 'error';
  if (/\[debug\]/i.test(t)) return 'debug';
  return 'info';
}

function normLog(l: LogLine | string): LogLine {
  if (typeof l !== 'string') return l.level === 'error' && /deprecated/i.test(l.text) ? { ...l, level: 'warn' } : l;
  const p = splitLogLine(l);
  if (p) return { ...p, level: guessLevel(p.text) };
  return { at: 0, level: guessLevel(l), source: '', text: l };
}

class AppState {
  ready = $state(false);
  page = $state<Page>('home');
  settingsTab = $state<SettingsTab>('main');
  /** Add-subscription form on the Servers page is open. */
  adding = $state(false);
  subs = $state<Subscription[]>([]);
  servers = $state<Server[]>([]);
  probes = $state<Record<string, Probe>>({});
  status = $state<Status>({ state: 'off', serverID: '', since: 0, up: 0, down: 0, upTotal: 0, downTotal: 0, error: '', step: '' });
  settings = $state<Settings | null>(null);
  profiles = $state<RoutingProfile[]>([]);
  logs = $state<LogLine[]>([]);
  coreVersion = $state('');
  probing = $state(false);
  busy = $state<Record<string, boolean>>({});
  toasts = $state<Toast[]>([]);
  systemDark = $state(false);
  readonly mock = isMock;
  /** Set when the Go side cannot be reached: the app shows an error screen, not data. */
  fatal = $state('');

  serverById = $derived(new Map(this.servers.map((s) => [s.id, s])));
  current = $derived(this.serverById.get(this.status.serverID));
  currentSub = $derived(this.subs.find((s) => s.id === this.current?.subID) ?? this.subs[0]);
  dark = $derived(this.settings?.theme === 'dark' || (this.settings?.theme !== 'light' && this.systemDark));

  async init() {
    const q = new URLSearchParams(location.search);
    const alias = PAGE_ALIAS[q.get('page') ?? ''];
    if (alias) { this.page = alias[0]; if (alias[1]) this.settingsTab = alias[1]; }
    const t = q.get('tab');
    if (t === 'main' || t === 'routing' || t === 'logs') this.settingsTab = t;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    this.systemDark = mq.matches;
    mq.addEventListener('change', (e) => (this.systemDark = e.matches));

    api.on('status', (s: Status) => (this.status = s));
    api.on('probe', (p: Probe) => (this.probes = { ...this.probes, [p.serverID]: p }));
    api.on('subscriptions', (subs: Subscription[] | null) => {
      if (Array.isArray(subs)) this.subs = subs;
      void this.loadServers();
    });
    api.on('log', (l: LogLine | string) => (this.logs = [...this.logs.slice(-999), normLog(l)]));

    try {
      // The first call proves the engine answers; a hung bridge must not look like "off".
      const status0 = await Promise.race([
        api.GetStatus(),
        new Promise<never>((_, rej) => setTimeout(() => rej(new Error('движок не ответил за 10 секунд')), 10_000)),
      ]);
      if (!status0 || typeof status0.state !== 'string') throw new Error('движок вернул непонятный ответ');
      const [subs, status, settings, profiles, logs, core] = await Promise.all([
        api.ListSubscriptions(), api.GetStatus(), api.GetSettings(), api.ListProfiles(),
        api.GetLogs(500), api.CoreVersion().catch(() => ''),
      ]);
      this.subs = subs ?? [];
      this.status = status;
      // Mock data ships with TUN on; screenshots must show what a fresh install really has.
      // Kill switch stays as the scenario set it (the "blocked" scenario needs it on).
      this.settings = isMock && !q.has('mockSettings')
        ? { ...settings, ...FRESH_DEFAULTS, mode: q.get('mode') === 'tun' ? 'tun' : 'proxy', killSwitch: settings.killSwitch }
        : settings;
      this.profiles = profiles ?? [];
      this.logs = (logs ?? []).map(normLog);
      this.coreVersion = core;
      await this.loadServers();
      if (api.GetProbes) {
        const ps = await api.GetProbes().catch(() => [] as Probe[]);
        this.probes = Object.fromEntries((ps ?? []).map((x) => [x.serverID, x]));
      }
    } catch (e) {
      const t = errText(e);
      this.fatal = /<html|<!doctype/i.test(t)
        ? 'интерфейс открыт не из программы Luch: на запросы ответил не движок'
        : t.slice(0, 240);
      return;
    }
    this.ready = true;
  }

  async loadServers() {
    this.servers = (await api.ListServers('').catch(() => [] as Server[])) ?? [];
  }

  toast(kind: Toast['kind'], text: string) {
    const id = Date.now() + Math.random();
    this.toasts = [...this.toasts, { id, kind, text }];
    setTimeout(() => (this.toasts = this.toasts.filter((t) => t.id !== id)), kind === 'error' ? 7000 : 3500);
  }

  /** Runs an action with a busy flag and turns failures into a toast. */
  async run<T>(key: string, fn: () => Promise<T>, okText?: string): Promise<T | undefined> {
    this.busy = { ...this.busy, [key]: true };
    try {
      const r = await fn();
      if (okText) this.toast('ok', okText);
      return r;
    } catch (e) {
      this.toast('error', errText(e));
      return undefined;
    } finally {
      this.busy = { ...this.busy, [key]: false };
    }
  }

  go(p: Page, tab?: SettingsTab) { this.page = p; if (tab) this.settingsTab = tab; }

  connect(serverID = this.settings?.serverID ?? '') { return this.run('connect', () => api.Connect(serverID)); }
  disconnect() { return this.run('connect', () => api.Disconnect()); }
  toggle() {
    const s = this.status.state;
    return s === 'off' || s === 'error' ? this.connect() : this.disconnect();
  }

  async pasteAndConnect(text?: string) {
    const r = await this.run('import', async () => {
      const t = text ?? (await api.readClipboard());
      if (!t.trim()) throw new Error('Буфер обмена пуст. Скопируйте ссылку подписки и нажмите ещё раз.');
      await api.ImportText(t);
      this.subs = await api.ListSubscriptions();
      await this.loadServers();
      return true;
    });
    if (!r) return;
    this.toast('ok', 'Подписка добавлена. Проверяем серверы и подключаемся.');
    await this.probeAll('');
    await this.connect('');
  }

  async probeAll(subID: string) {
    this.probing = true;
    try {
      const r = await api.ProbeAll(subID);
      if (Array.isArray(r)) this.probes = { ...this.probes, ...Object.fromEntries(r.map((p) => [p.serverID, p])) };
    } catch (e) {
      this.toast('error', errText(e));
    } finally {
      this.probing = false;
    }
  }

  async saveSettings(patch: Partial<Settings>) {
    if (!this.settings) return;
    const next = { ...this.settings, ...patch };
    this.settings = next;
    await this.run('settings', () => api.SaveSettings($state.snapshot(next) as Settings));
  }

  async listProcesses(): Promise<ProcessInfo[]> {
    const r = (await this.run('procs', () => api.ListProcesses())) ?? [];
    return r.map((p) => (typeof p === 'string' ? { name: p } : p));
  }
}

export const app = new AppState();
export { api };
