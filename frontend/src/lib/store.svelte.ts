import { api, isMock } from './api';
import { splitLogLine } from './format';
import { connectToServer } from './connect';
import type {
  CoreInfo, ImportRequest, LogLine, Probe, ProcessInfo, RoutingProfile, Server, Settings, SiteCheck, Status, Subscription, UsageDay,
} from './types';

export type Page = 'home' | 'servers' | 'routing' | 'stats' | 'settings' | 'logs';
// Old page and tab names (v1 sections, v2 Settings tabs) still open the right place.
const PAGE_ALIAS: Record<string, Page> = {
  home: 'home', servers: 'servers', subs: 'servers', settings: 'settings', main: 'settings',
  routing: 'routing', logs: 'logs', stats: 'stats', traffic: 'stats',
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
  /** Add-subscription form on the Servers page is open. */
  adding = $state(false);
  subs = $state<Subscription[]>([]);
  // Raw (not deeply reactive): 500+ servers and frequent probe/status events stay cheap.
  // Every change replaces the object, which is what the event handlers do anyway.
  servers = $state.raw<Server[]>([]);
  probes = $state.raw<Record<string, Probe>>({});
  /** Probes the list is sorted by: frozen while "Проверить все" runs so rows do not jump. */
  sortProbes = $state.raw<Record<string, Probe>>({});
  status = $state.raw<Status>({ state: 'off', serverID: '', since: 0, up: 0, down: 0, upTotal: 0, downTotal: 0, error: '', step: '' });
  /** Last 60 speed samples while connected (bytes/s), for the traffic page. */
  speeds = $state.raw<{ up: number; down: number }[]>([]);
  isAdmin = $state<boolean | undefined>(undefined);
  /** Text after RestartAsAdmin failed (UAC refused or else); cleared on the next try. */
  adminError = $state('');
  imports = $state<ImportRequest[]>([]);
  sites = $state.raw<SiteCheck[]>([]);
  sitesAt = $state(0);
  usage = $state.raw<UsageDay[]>([]);
  settings = $state<Settings | null>(null);
  profiles = $state<RoutingProfile[]>([]);
  logs = $state<LogLine[]>([]);
  coreVersion = $state('');
  /** From CoreVersions(); empty when the engine has no such method yet. */
  cores = $state.raw<CoreInfo[]>([]);
  probing = $state(false);
  busy = $state<Record<string, boolean>>({});
  reportPath = $state('');
  reportProgress = $state('');
  toasts = $state<Toast[]>([]);
  systemDark = $state(false);
  readonly mock = isMock;
  private pending: Record<string, Probe> = {};
  private flushTimer: ReturnType<typeof setTimeout> | undefined;
  /** Set when the Go side cannot be reached: the app shows an error screen, not data. */
  fatal = $state('');

  serverById = $derived(new Map(this.servers.map((s) => [s.id, s])));
  favorites = $derived(new Set(this.settings?.favorites ?? []));
  current = $derived(this.serverById.get(this.status.serverID));
  currentSub = $derived(this.subs.find((s) => s.id === this.current?.subID) ?? this.subs[0]);
  dark = $derived(this.settings?.theme === 'dark' || (this.settings?.theme !== 'light' && this.systemDark));

  async init() {
    const q = new URLSearchParams(location.search);
    const alias = PAGE_ALIAS[q.get('tab') ?? ''] ?? PAGE_ALIAS[q.get('page') ?? ''];
    if (alias) this.page = alias;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    this.systemDark = mq.matches;
    mq.addEventListener('change', (e) => (this.systemDark = e.matches));

    api.on('status', (s: Status) => this.onStatus(s));
    // Probe events come in bursts (one per server): apply them in batches, not one render each.
    api.on('probe', (p: Probe) => {
      this.pending[p.serverID] = p;
      this.flushTimer ??= setTimeout(() => this.flushProbes(), 150);
    });
    api.on('import-request', (r: ImportRequest) => {
      if (r && r.id && !this.imports.some((x) => x.id === r.id)) this.imports = [...this.imports, r];
    });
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
      this.onStatus(status);
      void api.IsAdmin?.().then((v) => (this.isAdmin = !!v)).catch(() => {});
      void this.loadCores();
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
        this.sortProbes = this.probes;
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

  go(p: Page) { this.page = p; }

  private onStatus(s: Status) {
    const prev = this.status;
    this.status = s;
    if (s.state === 'on') {
      const next = this.speeds.length >= 60 ? this.speeds.slice(1) : this.speeds.slice();
      next.push({ up: s.up || 0, down: s.down || 0 });
      this.speeds = next;
    } else if (this.speeds.length) this.speeds = [];
    if (prev.state !== s.state || prev.serverID !== s.serverID) { this.sites = []; this.sitesAt = 0; }
  }

  private flushProbes() {
    this.flushTimer = undefined;
    const batch = this.pending;
    this.pending = {};
    if (Object.keys(batch).length) this.probes = { ...this.probes, ...batch };
    if (!this.probing) this.sortProbes = this.probes;
  }

  connect(serverID = this.settings?.serverID ?? '') { this.adminError = ''; return this.run('connect', () => api.Connect(serverID)); }
  /** One click on a server: one Connect in Go (see connect.ts). */
  connectTo(id: string) {
    const r = connectToServer(this.settings, id, (x) => this.connect(x));
    this.settings = r.settings;
    return r.result;
  }
  disconnect() { return this.run('disconnect', () => api.Disconnect()); }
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
      if (Array.isArray(r)) for (const p of r) this.pending[p.serverID] = p;
    } catch (e) {
      this.toast('error', errText(e));
    } finally {
      this.probing = false;
      clearTimeout(this.flushTimer);
      this.flushProbes();
    }
  }

  /** Checks one server; the result also arrives as a probe event. */
  async probeOne(id: string) {
    const p = await this.run(`p${id}`, () => api.ProbeServer(id));
    if (p && typeof p === 'object') { this.pending[id] = p; clearTimeout(this.flushTimer); this.flushProbes(); }
  }

  toggleFavorite(id: string) {
    const f = this.settings?.favorites ?? [];
    void this.saveSettings({ favorites: f.includes(id) ? f.filter((x) => x !== id) : [...f, id] });
  }

  /** TUN without rights: restart elevated (UAC). On refusal the old window keeps working. */
  async restartAsAdmin() {
    this.adminError = '';
    this.busy = { ...this.busy, admin: true };
    try {
      await api.RestartAsAdmin(this.settings?.serverID ?? '');
      this.isAdmin = await api.IsAdmin().catch(() => this.isAdmin);
    } catch (e) {
      this.adminError = errText(e);
    } finally {
      this.busy = { ...this.busy, admin: false };
    }
  }

  async useProxy() {
    this.adminError = '';
    await this.saveSettings({ mode: 'proxy' });
    return this.connect();
  }

  async checkSites() {
    const r = await this.run('sites', () => api.CheckSites());
    if (Array.isArray(r)) { this.sites = r; this.sitesAt = Date.now(); }
  }

  async loadCores() {
    const r = await api.CoreVersions?.().catch(() => null);
    if (Array.isArray(r)) this.cores = r;
  }

  async loadUsage(days = 30) {
    const r = await api.GetUsage(days).catch(() => null);
    if (Array.isArray(r)) this.usage = r;
  }

  async answerImport(r: ImportRequest, accept: boolean) {
    this.imports = this.imports.filter((x) => x.id !== r.id);
    const ok = await this.run('confirm', () => api.ConfirmImport(r.id, accept), accept ? 'Добавлено' : undefined);
    if (accept && ok !== undefined) { this.subs = await api.ListSubscriptions(); await this.loadServers(); }
  }

  async saveSettings(patch: Partial<Settings>) {
    if (!this.settings) return;
    const next = { ...this.settings, ...patch };
    this.settings = next;
    // A refused/failed restart as administrator only matters while TUN is chosen.
    if (next.mode !== 'tun') this.adminError = '';
    await this.run('settings', () => api.SaveSettings($state.snapshot(next) as Settings));
  }

  async listProcesses(): Promise<ProcessInfo[]> {
    const r = (await this.run('procs', () => api.ListProcesses())) ?? [];
    return r.map((p) => (typeof p === 'string' ? { name: p } : p));
  }
}

export const app = new AppState();
export { api };
