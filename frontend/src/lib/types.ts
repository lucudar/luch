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
}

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
