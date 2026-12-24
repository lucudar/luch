import { test } from 'node:test';
import assert from 'node:assert/strict';
import { summarize, humanRule } from '../src/lib/routing.ts';

test('summarize happ profile', () => {
  const s = summarize({ GlobalProxy: 'true', DirectSites: ['geosite:category-ru', 'geosite:private'], DirectIp: ['geoip:private', 'geoip:direct'],
    ProxySites: ['geosite:youtube'], BlockSites: ['geosite:category-ads-all'], RemoteDNSType: 'DoH', RemoteDNSDomain: 'https://cloudflare-dns.com/dns-query' });
  assert.deepEqual(s.direct, ['Российские сайты', 'Локальная сеть', 'Список прямого доступа roscomvpn']);
  assert.deepEqual(s.proxy, ['YouTube']);
  assert.deepEqual(s.block, ['Реклама']);
  assert.equal(s.rest, 'proxy');
  assert.equal(s.dns, 'DoH · cloudflare-dns.com');
});
test('garbage is safe', () => {
  const s = summarize(null);
  assert.deepEqual([s.direct, s.proxy, s.block], [[], [], []]);
  assert.equal(summarize({ GlobalProxy: 'false' }).rest, 'direct');
  assert.equal(humanRule('domain:example.com'), 'example.com');
  assert.equal(humanRule('geosite:tiktok'), 'tiktok');
});
