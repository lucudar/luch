// Own site rules and site checks. Pure: covered by tests/sites.test.ts.
import type { SiteCheck, SiteRule } from './types';

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const DOMAIN = /^(?=.{1,253}$)(\*\.)?([a-zа-яё0-9](?:[a-zа-яё0-9-]{0,61}[a-zа-яё0-9])?\.)+[a-zа-яё0-9-]{2,63}$/i;

export type RuleKind = 'domain' | 'ip' | 'cidr';

/** Turns what a person types or pastes (a link, "www.site.com/page", an IP, a CIDR) into a rule value. */
export function parseSiteRule(input: string): { value: string; kind: RuleKind } | { error: string } {
  let v = input.trim().toLowerCase();
  if (!v) return { error: 'Введите сайт, IP-адрес или подсеть' };
  v = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/[/?#].*$/, (m) => (/^\/\d{1,3}$/.test(m) ? m : ''));
  v = v.replace(/:\d+$/, '').replace(/^www\./, '').replace(/\.$/, '');
  const cidr = /^(.+)\/(\d{1,3})$/.exec(v);
  if (cidr) {
    if (IPV4.test(cidr[1]) && +cidr[2] <= 32) return { value: v, kind: 'cidr' };
    if (cidr[1].includes(':') && +cidr[2] <= 128) return { value: v, kind: 'cidr' };
    return { error: 'Подсеть записывается так: 10.0.0.0/8' };
  }
  if (IPV4.test(v)) return { value: v, kind: 'ip' };
  if (/^[0-9a-f:]+$/.test(v) && v.includes(':') && v.split(':').length > 2) return { value: v, kind: 'ip' };
  if (DOMAIN.test(v)) return { value: v.replace(/^\*\./, ''), kind: 'domain' };
  return { error: 'Не похоже на адрес сайта: пример youtube.com, 1.2.3.4 или 10.0.0.0/8' };
}

export function addRule(rules: SiteRule[], value: string, action: SiteRule['action']): SiteRule[] {
  const rest = rules.filter((r) => r.value !== value);
  return [...rest, { value, action }];
}

export const siteStateLabel: Record<SiteCheck['state'], string> = {
  ok: 'Открывается', slow: 'Медленно', blocked: 'Не открывается', down: 'Не отвечает',
};

/** One line above the per-site chips on Home: a count, not the names (the chips show them). */
export function siteSummary(list: SiteCheck[]): string {
  if (!list.length) return '';
  const bad = list.filter((x) => x.state === 'blocked' || x.state === 'down').length;
  if (!bad) return list.some((x) => x.state === 'slow') ? 'Все сайты открываются, часть медленно' : 'Все сайты открываются';
  if (bad === list.length) return 'Через этот сервер сайты не открываются';
  return `Открываются ${list.length - bad} из ${list.length}`;
}
