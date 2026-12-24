// Reading a Happ/INCY routing profile for display. Pure: covered by tests.
export interface ProfileSummary {
  direct: string[]; proxy: string[]; block: string[];
  rest: 'proxy' | 'direct'; dns: string;
}

const NAMES: Record<string, string> = {
  'geosite:category-ru': 'Российские сайты', 'geosite:private': 'Локальная сеть', 'geoip:private': 'Локальная сеть',
  'geoip:direct': 'Список прямого доступа roscomvpn', 'geosite:yandex': 'Яндекс', 'geosite:vk': 'ВКонтакте', 'geosite:category-gov-ru': 'Госуслуги и госсайты',
  'geosite:steam': 'Steam', 'geosite:youtube': 'YouTube', 'geosite:telegram': 'Telegram', 'geoip:telegram': 'Telegram (IP)',
  'geosite:discord': 'Discord', 'geosite:instagram': 'Instagram', 'geosite:x': 'X (Twitter)', 'geosite:openai': 'ChatGPT',
  'geosite:category-ru-blocked': 'Заблокированные в России', 'geosite:category-ads-all': 'Реклама', 'geosite:win-spy': 'Телеметрия Windows',
  'geosite:google': 'Google', 'geosite:meta': 'Meta', 'geosite:netflix': 'Netflix', 'geosite:spotify': 'Spotify',
};

export function humanRule(r: string): string {
  if (NAMES[r]) return NAMES[r];
  const m = /^(geosite|geoip):(.+)$/.exec(r);
  if (m) return m[2];
  return r.replace(/^(domain|full|regexp|keyword):/, '');
}

const arr = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
const uniq = (xs: string[]) => [...new Set(xs)];

export function summarize(raw: unknown): ProfileSummary {
  const o = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const global = String(o.GlobalProxy ?? o.globalProxy ?? 'true').toLowerCase() !== 'false';
  const dnsType = String(o.RemoteDNSType ?? '');
  const dnsAddr = String(o.RemoteDNSDomain || o.RemoteDNSIP || '');
  return {
    direct: uniq([...arr(o.DirectSites), ...arr(o.DirectIp)].map(humanRule)),
    proxy: uniq([...arr(o.ProxySites), ...arr(o.ProxyIp)].map(humanRule)),
    block: uniq([...arr(o.BlockSites), ...arr(o.BlockIp)].map(humanRule)),
    rest: global ? 'proxy' : 'direct',
    dns: dnsType || dnsAddr ? `${dnsType}${dnsType && dnsAddr ? ' · ' : ''}${dnsAddr.replace(/^https?:\/\//, '').replace(/\/.*$/, '')}` : '',
  };
}
