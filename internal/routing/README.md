# routing

`BuiltIn() model.RoutingProfile`, `Parse(text) (model.RoutingProfile,error)`,
`Compile(profile) (Result,error)`.

`SiteRules([]model.SiteRule) ([]any,error)` компилирует личные правила
домен/IP/CIDR, сохраняя порядок. Поддомены включены, Unicode-домены приводятся
к IDNA, CIDR нормализуется. URL, путь, порт и произвольные regexp не принимаются.
Ошибочное правило не пропускается молча. `xrayconf` ставит эти правила выше
профиля и per-app, после обязательных endpoint/DNS исключений TUN.

Свой перевод документированного формата Happ/INCY, без кода их приложений:
`Direct/Proxy/BlockSites`, `Direct/Proxy/BlockIp`, `RouteOrder`,
`GlobalProxy`, `DomainStrategy`, Remote/Domestic DNS (DoH/DoU),
`DnsHosts`, `FakeDNS`, URL геобаз. Boolean-поля принимают строки и JSON bool.
Неизвестные поля остаются в `Raw`; дополнительные механизмы других клиентов
(Premium API, chunk-downloads, их UI-настройки) не исполняются.

`Parse` работает офлайн: JSON, base64 JSON, открытые `happ://routing/...` /
`incy://autorouting/...`. Удалённый URL возвращается в `SourceURL`, без `Raw`;
`Compile` требует предварительно загрузить его. `subs.Fetch` делает загрузку
профилей, явно объявленных подпиской. Профиль не выполняет команды приложения.

Теги Xray: `luch-proxy`, `luch-direct`, `luch-block`, `luch-dns`.
Правила DNS стоят перед категориями, затем порядок профиля, затем явное
финальное правило (proxy по умолчанию). Доменные имена DoH закрепляются
за bootstrap IP, системный DNS для DoH bootstrap не нужен.

Встроенный профиль использует `geosite:category-ru` и `geoip:direct`
**roscomvpn**. В фактическом roscom `geoip.dat` нет тега `RU`:
есть `DIRECT`, `PRIVATE`, `WHITELIST`. Поэтому DIRECT — категория
поддерживаемой базы, не независимая географическая гарантия «все IP РФ».
`.ru`, `.su`, `.рф` (punycode) явно идут напрямую и без геобаз.
С `GeoDir=""` `xrayconf.Build` удаляет geo-зависимости, оставляет явные
правила и добавляет приватные CIDR напрямую; IP-геоклассификация недоступна.

`GeoIPURL`/`GeoSiteURL` нужны менеджеру геобаз. Этот пакет ничего не скачивает
и не меняет таблицу маршрутизации операционной системы.
