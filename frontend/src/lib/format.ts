// Pure helpers: Russian plurals, sizes, times, labels. Covered by tests/format.test.ts.
import type { ConnState, ProbeState } from './types';

export function plural(n: number, one: string, few: string, many: string): string {
  const a = Math.abs(n) % 100, b = a % 10;
  if (a > 10 && a < 20) return many;
  if (b > 1 && b < 5) return few;
  if (b === 1) return one;
  return many;
}

const nf1 = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 1 });
const nf0 = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 0 });

export function bytes(n: number): string {
  if (!n || n < 0) return '0 Б';
  const u = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${(v >= 100 || i === 0 ? nf0 : nf1).format(v)} ${u[i]}`;
}

/** Bytes per second -> megabits per second text. */
export function speed(bps: number): string {
  const mbit = (bps * 8) / 1_000_000;
  if (mbit < 0.1) return `${nf0.format((bps * 8) / 1000)} Кбит/с`;
  return `${(mbit >= 10 ? nf0 : nf1).format(mbit)} Мбит/с`;
}

export function kbps(k: number): string {
  if (!k) return '';
  return k >= 1000 ? `${(k >= 10000 ? nf0 : nf1).format(k / 1000)} Мбит/с` : `${nf0.format(k)} Кбит/с`;
}

export function duration(sec: number): string {
  sec = Math.max(0, Math.floor(sec));
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  const p = (x: number) => String(x).padStart(2, '0');
  return h ? `${h}:${p(m)}:${p(s)}` : `${m}:${p(s)}`;
}

export function ago(ts: number, nowSec = Date.now() / 1000): string {
  if (!ts) return 'никогда';
  const d = Math.max(0, Math.floor(nowSec - ts));
  if (d < 60) return 'только что';
  const m = Math.floor(d / 60);
  if (m < 60) return `${m} ${plural(m, 'минуту', 'минуты', 'минут')} назад`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} ${plural(h, 'час', 'часа', 'часов')} назад`;
  const days = Math.floor(h / 24);
  return `${days} ${plural(days, 'день', 'дня', 'дней')} назад`;
}

/** "осталось 12 дней", "закончилась", "" for never. */
export function expiry(ts: number, nowSec = Date.now() / 1000): { text: string; soon: boolean; over: boolean } {
  if (!ts) return { text: 'бессрочно', soon: false, over: false };
  const d = Math.ceil((ts - nowSec) / 86400);
  if (d <= 0) return { text: 'срок закончился', soon: true, over: true };
  return { text: `${plural(d, 'остался', 'осталось', 'осталось')} ${d} ${plural(d, 'день', 'дня', 'дней')}`, soon: d <= 3, over: false };
}

export const probeLabel: Record<ProbeState, string> = {
  ok: 'Работает',
  slow: 'Медленно',
  frozen: 'Замирает',
  blocked: 'Заблокирован',
  down: 'Не отвечает',
  unknown: 'Не проверен',
};

export const probeRank: Record<ProbeState, number> = { ok: 0, slow: 1, unknown: 2, frozen: 3, blocked: 4, down: 5 };

export const stateTitle: Record<ConnState, string> = {
  off: 'Не подключено',
  connecting: 'Подключаемся',
  on: 'Подключено',
  switching: 'Меняем сервер',
  error: 'Не подключилось',
};

export interface StepInfo { id: string; label: string; hint: string }
export const STEPS: StepInfo[] = [
  { id: 'sub', label: 'Подписка', hint: 'список серверов' },
  { id: 'server', label: 'Сервер', hint: 'выбор по проверке' },
  { id: 'core', label: 'Ядро', hint: 'запуск Xray' },
  { id: 'net', label: 'Сеть', hint: 'прокси или TUN' },
  { id: 'check', label: 'Трафик', hint: 'реальная загрузка' },
];

export function stepIndex(step: string): number {
  return STEPS.findIndex((s) => s.id === step);
}


export function protoLine(p: { protocol: string; transport: string; security: string; core?: string }): string {
  const name: Record<string, string> = { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks', hysteria2: 'Hysteria 2', hy2: 'Hysteria 2', hysteria: 'Hysteria', tuic: 'TUIC', anytls: 'AnyTLS', wireguard: 'WireGuard', ssh: 'SSH', socks: 'SOCKS', http: 'HTTP' };
  const tr: Record<string, string> = { tcp: 'TCP', xhttp: 'XHTTP', ws: 'WS', grpc: 'gRPC', udp: '', httpupgrade: 'HTTPUpgrade', kcp: 'mKCP', quic: 'QUIC' };
  const sec: Record<string, string> = { reality: 'Reality', tls: 'TLS', none: '', '': '' };
  return [name[p.protocol] ?? p.protocol, tr[p.transport] ?? p.transport, sec[p.security] ?? p.security, p.core === 'singbox' ? 'sing-box' : '']
    .filter(Boolean).join(' · ');
}

/** Engine text shown as is, only the long dash is replaced: the UI does not use it. */
export function plain(t: string | undefined | null): string {
  return (t ?? '').replace(/\s+—\s+/g, ': ').replace(/—/g, '-');
}

/** The engine logs plain lines "15:04:05 [source] text". Split them so the journal fills its
 *  time and source columns; `at` is today's local time in unix seconds. Other text: null. */
export function splitLogLine(line: string, now = new Date()): { at: number; source: string; text: string } | null {
  const m = /^(\d{2}):(\d{2}):(\d{2}) \[([^\]]{1,24})\] ([\s\S]*)$/.exec(line);
  if (!m) return null;
  const d = new Date(now);
  d.setHours(+m[1], +m[2], +m[3], 0);
  if (d.getTime() - now.getTime() > 60_000) d.setDate(d.getDate() - 1); // logged before midnight
  return { at: Math.floor(d.getTime() / 1000), source: m[4], text: m[5] };
}
