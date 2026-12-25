// Mirrors internal/model/model.go (json names are authoritative there).

export interface Subscription {
  id: string;
  name: string;
  url: string;
  userAgent: string;
  updateHours: number;
  updatedAt: number; // unix seconds
  used: number; // bytes
  total: number; // bytes, 0 = unlimited
  expiresAt: number; // unix seconds, 0 = never
  supportURL: string;
  webURL: string;
  announce: string;
  lastError: string;
  serverIDs: string[] | null;
}

export interface Server {
  id: string;
  subID: string;
  name: string;
  country: string;
  protocol: string;
  transport: string;
  security: string;
  address: string;
  port: number;
  outbound?: unknown;
  fullConfig?: unknown;
  unsupported: string;
  /** Engine that runs the server: "xray" (also when empty) or "singbox". */
  core?: string;
  singbox?: unknown;
  /** Short notes in Russian, not errors (e.g. certificate check disabled in the link). */
  notes?: string[] | null;
}

export type ProbeState = 'ok' | 'slow' | 'frozen' | 'blocked' | 'down' | 'unknown';

export interface Probe {
  serverID: string;
  state: ProbeState;
  connectMs: number;
  firstByteMs: number;
  bytes: number;
  kbps: number;
  at: number;
  reason: string;
  /** The server works on this network only with TLS ClientHello fragmentation. */
  fragment?: boolean;
}

export interface RoutingProfile {
  id: string;
  name: string;
  sourceURL: string;
  raw: unknown; // Happ/INCY profile JSON
  builtIn: boolean;
}

export type RuleAction = 'proxy' | 'direct' | 'block';
export interface AppRule {
  process: string;
  action: RuleAction;
}

export interface Settings {
  mode: 'tun' | 'proxy';
  profileID: string;
  serverID: string; // "" = auto
  appRules: AppRule[] | null;
  killSwitch: boolean;
  autoStart: boolean;
  autoConnect: boolean;
  sendHWID: boolean;
  fingerprint: string;
  fragment: 'off' | 'auto' | 'on';
  theme: string; // system|light|dark
  // 0.3.0 (optional: an older engine does not send them)
  siteRules?: SiteRule[] | null;
  favorites?: string[] | null;
  hyUpMbps?: number; // 0 = auto
  hyDownMbps?: number;
  runAsAdmin?: boolean;
  handleLinks?: boolean;
  notify?: boolean;
  // feat/luch-core: '' | 'xray' = xray.exe as up to 0.3.4, 'luch' = luch-core.exe
  engine?: '' | 'xray' | 'luch';
}

export interface SiteRule {
  value: string; // domain, IP or CIDR
  action: RuleAction;
}

export type SiteState = 'ok' | 'slow' | 'blocked' | 'down';
export interface SiteCheck { name: string; host: string; state: SiteState; ms: number; reason: string }
/** One engine binary: name xray|singbox, version "" when not found. */
export interface CoreInfo { name: string; version: string; license: string; sourceURL: string }
export interface UsageDay { day: string; up: number; down: number }
export interface ImportRequest { id: string; kind: 'subscription' | 'server' | 'profile' | string; host: string }

export type ConnState = 'off' | 'connecting' | 'on' | 'switching' | 'error';

export interface Status {
  state: ConnState;
  serverID: string;
  since: number;
  up: number;
  down: number;
  upTotal: number;
  downTotal: number;
  error: string;
  step: string;
  /** Kill switch holds the network closed after a failure. */
  netBlocked?: boolean;
  /** Plain note, not an error (e.g. routing databases still loading). */
  notice?: string;
  /** TUN chosen but no admin rights: a question to the person, not an error. */
  needAdmin?: boolean;
}

/** Frontend view of a log line. The backend may also send plain strings. */
export interface LogLine {
  at: number;
  level: 'debug' | 'info' | 'warn' | 'error';
  source: string;
  text: string;
}

export interface ProcessInfo {
  name: string;
  path?: string;
}
