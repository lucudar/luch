// Server list view: search, filter, sort. Pure: covered by tests/servers.test.ts.
import type { Probe, ProbeState, Server } from './types';
import { probeRank } from './format.ts';

export type ServerFilter = 'all' | 'fav' | 'ok' | 'bad';
export type ServerSort = 'quality' | 'speed' | 'name' | 'country';

export function rankOf(s: Server, probes: Record<string, Probe | undefined>): number {
  return s.unsupported ? 9 : probeRank[(probes[s.id]?.state ?? 'unknown') as ProbeState] ?? 2;
}

/** Lower-case text a search matches: name, country code, protocol and transport. */
export function haystack(s: Server): string {
  return `${s.name} ${s.country} ${s.protocol} ${s.transport} ${s.security} ${s.core === 'singbox' ? 'sing-box singbox' : ''}`.toLowerCase();
}

export function matches(s: Server, q: string): boolean {
  const words = q.toLowerCase().trim().split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const h = haystack(s);
  return words.every((w) => h.includes(w));
}

export function passes(s: Server, f: ServerFilter, probes: Record<string, Probe | undefined>, fav: Set<string>): boolean {
  if (f === 'all') return true;
  if (f === 'fav') return fav.has(s.id);
  const r = rankOf(s, probes);
  return f === 'ok' ? r <= 1 : r >= 3 && r < 9;
}

export function sortServers(list: Server[], by: ServerSort, probes: Record<string, Probe | undefined>, fav: Set<string>): Server[] {
  const kb = (s: Server) => probes[s.id]?.kbps ?? 0;
  const cmp: Record<ServerSort, (a: Server, b: Server) => number> = {
    quality: (a, b) => rankOf(a, probes) - rankOf(b, probes) || kb(b) - kb(a),
    speed: (a, b) => kb(b) - kb(a) || rankOf(a, probes) - rankOf(b, probes),
    name: (a, b) => a.name.localeCompare(b.name, 'ru'),
    country: (a, b) => (a.country || 'ZZ').localeCompare(b.country || 'ZZ') || a.name.localeCompare(b.name, 'ru'),
  };
  // Favourites first, then the chosen order; unsupported always last.
  return [...list].sort((a, b) => (+!!a.unsupported - +!!b.unsupported) || (+fav.has(b.id) - +fav.has(a.id)) || cmp[by](a, b));
}

export function countStates(list: Server[], probes: Record<string, Probe | undefined>): { ok: number; bad: number } {
  let ok = 0, bad = 0;
  for (const x of list) { const r = rankOf(x, probes); if (r <= 1) ok++; else if (r >= 3 && r < 9) bad++; }
  return { ok, bad };
}
