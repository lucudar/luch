# xrayconf

Целевое ядро: официальный **Xray 26.12.22**, commit `cb0b20e`.

`Build(Input) ([]byte,error)` принимает типы контракта. Устанавливает свои
loopback-only SOCKS/HTTP слушатели, опциональную loopback StatsService API,
DNS, статистику, профиль маршрутизации, TUN. `User`/`Pass` применяются к обоим
локальным прокси; Windows system proxy не поддерживает пароль — вызывающий
код должен показывать ограничение и явно выбирать режим без пароля.

## Обязательства вызывающего кода

- Писать конфигурацию с правами только владельца: в ней UUID и пароли.
- Никогда не логировать входной `Server` или возвращённый JSON.
- До запуска выполнять `xray run -test -config <file>`.
- При `GeoDir!=""` передавать дочернему процессу
  `XRAY_LOCATION_ASSET=<GeoDir>`. Абсолютный `ext:C:\...` не используется:
  Xray отделяет имя geodata от категории двоеточием.
- `GeoDir==""` означает доступный первый запуск **без геобаз**:
  geo-категории исключены, explicit правила сохранены, приватные CIDR direct,
  прочее по финальному правилу профиля (proxy по умолчанию). Это деградация,
  а не полная географическая маршрутизация.
- При непустом `GeoDir` отсутствующая/пустая нужная база — явная ошибка,
  не тихий пропуск защиты.

Полные JSON от провайдера в `Server.FullConfig` сохраняются при импорте,
но Build берёт из них **outbounds и их цепочки**, не чужие слушатели,
API, логи, маршрутизацию или системные настройки. Локальная политика всегда
принадлежит пользователю. Неоднозначные legacy multi-address/multi-user
outbounds и отсутствующие detour-теги отклоняются.

В Xray 26.12.22 удалены старые `settings.vnext` / `settings.servers`.
Один endpoint + один пользователь автоматически переводятся в flat settings
для VLESS/VMess/Trojan/Shadowsocks/SOCKS/HTTP; исходный подписочный JSON не
переписывается. `alterId!=0` VMess не выдаётся за рабочий.

TUN-конфиг использует реальные поля pinned core:
dual-stack gateway/DNS, `autoSystemRoutingTable`, `autoOutboundsInterface`,
`autoSystemWfpBlockLeak`. DNS — адреса соседнего узла `.2`/`::2`, **не**
собственный адрес TUN-адаптера `.1`/`::1`, иначе Windows доставляет запрос
локально, минуя Wintun. Linux-only зависимость от `resolvectl` не включается.
`KillSwitch` для Xray добавляет WFP `all`; для моста sing-box всегда остаются
`dns` + `misconfigtun`, потому что Xray `all` не разрешает второй процесс.
Полную блокировку с разрешением обоих ядер держит отдельный WFP-модуль движка.
Это возможности ядра; жизненный цикл,
админ-права, Wintun и восстановление сети принадлежат движку.
**TUN/WFP/DNS/IPv6 под настоящей Windows здесь не проверялись.**
Process rules отклоняются в proxy-режиме вместо ложного обещания per-app.
`Fragment=auto` не меняет транспорт; явный `on` создаёт TCP fragment detour,
UDP/Hysteria такое значение отклоняет.

`Settings.siteRules` имеют приоритет над правилами приложений и профиля.
В TUN выше них остаются только точные исключения endpoint сервера и перехват
DNS. `ServerIP` — IP, разрешённый движком до подъёма TUN; он не меняет TLS
identity. Для моста sing-box он сохраняет прежнее direct-исключение, но
разрешённое имя нативного Xray не даёт всему общему IP обходить SiteRules.
Sing-box дополнительно привязывает исходящие соединения к физическому адаптеру.
Для моста `Core=singbox` глобальные фрагментация/отпечаток не применяются
к plaintext SOCKS: ими управляет `singconf` на удалённом TLS.

## Заранее разрешённые адреса Xray

Для `Core=xray` (или пустого Core) непустой `Input.ServerIP` также заменяет
именно dial-адрес основного outbound на IP. Имя TLS и HTTP не подменяются:
явные SNI/Host/authority, pin, VCN, ECH и Reality остаются прежними, а
отсутствующие SNI/Host/authority становятся явными эквивалентами исходных
умолчаний Xray 26.12.22. Исходный `Server`/JSON не мутирует.

`DialHosts(Server) []string` возвращает только имена реальных endpoint:
основного, достижимых detour и отдельных XHTTP `downloadSettings.address`,
включая эффективный `extra.downloadSettings`. TLS SNI, HTTP Host, пути и
произвольные payload не являются dial-адресами. IP-литералы и дубли исключены;
ASCII-регистр и завершающая DNS-точка эквивалентны, поддомены — нет.
Функция не выполняет сетевых запросов.

Обход знает схему `settings.address` у VLESS, VMess, Trojan, Shadowsocks,
SOCKS, HTTP и Hysteria, плюс адреса отдельных XHTTP download-потоков.
Он не переписывает WireGuard `peers[].endpoint`: это вне проверенной здесь
матрицы транспортов и по-прежнему может требовать DNS.

Вызывающий движок разрешает эти имена и передаёт дополнительные результаты
через `Input.ServerIPs map[string]string`. Отдельное download-имя получает
только свой IP из карты, никогда IP другого основного имени. Не найденные
имена остаются как есть; без ServerIP/ServerIPs поведение прежнее.
В TUN для `Core=xray` (или пустого Core) с исходным адресом-именем остаётся
только прежнее исключение `full:имя`. Ни `ServerIP`, ни `ServerIPs` не создают
правил IP→direct: иначе другой сайт на общем CDN-IP обходил бы `siteRules`,
даже на том же порту443. Сам Xray привязывает dial-адрес независимо от таблицы
маршрутов приложений. Для исходного IP-литерала и моста `Core=singbox`
direct-исключения сохраняют поведение0.3.2. Движок передаёт адреса только
в TUN; сам Build можно функционально проверить через loopback proxy.
Windows отсутствие петли требует отдельной проверки движка.

Неполные нативные `downloadSettings` без адреса не достраиваются по догадке:
в pinned core они не наследуют адрес/TLS основного потока. Неиспользуемые
outbound и затенённые настройки полного JSON не переписываются.

Скорости HY2 в pinned Xray задаются через
`streamSettings.finalmask.quicParams`, а не устаревший `hysteriaSettings`:
без подсказок `congestion=bbr`; положительные настройки —
`congestion=brutal`, `brutalUp`/`brutalDown` с единицей `mbps`.
Подсказки подписки сохраняются, положительные значения настроек их заменяют.

## Воспроизводимые проверки

```sh
go test -race -cover ./internal/{links,subs,routing,xrayconf,singconf}
go vet ./internal/{links,subs,routing,xrayconf,singconf}
XRAY_BIN=/absolute/path/xray XRAY_GEODIR=/absolute/path/roscom-data \
  go test -count=1 -v ./internal/links ./internal/xrayconf
```

Без `XRAY_BIN` внешние проверки пропускаются **явно**. Они ничего не скачивают.
`TestLocalTransportTraffic` генерирует свои ключи/локальную TLS CA и поднимает
локально Reality, XHTTP+TLS, WS+TLS, Hysteria2 (QUIC).
Каждая ссылка проходит `links.Parse→Build`, оба конфига — реальный
`xray run -test`, затем загружаются и побайтно сравниваются **393216 байт**
через авторизованный HTTP proxy. TLS не выключается.
После остановки VPN-сервера повторный запрос обязан перестать работать:
тест не может «позеленеть» из-за прямого доступа к loopback.

Серверная fixture разрешает только свой loopback explicit firewall rule:
новое ядро правильно запрещает private-назначения серверным inbound по умолчанию.
Чужие ключи, серверы и подписки не используются.

`TestLocalServerIP033*` использует неотвечающий DNS с отдельным direct-тегом,
зарезервированные `.test` имена, свои CA и сертификаты. До IP-подмены запрос
не проходит, контроль действительно достигает DNS; после неё TCP/WS/gRPC/
XHTTP/HY2 с настоящей сменой портов передают по 557056 Б вверх и вниз без
единого DNS-запроса. Проверяются исходные HTTP Host/SNI двух XHTTP-потоков,
gRPC authority через HTTP/2 front proxy, CA/pin/VCN/ECH, полный JSON,
Reality и отказы при чужом сертификате/ключе. Это функциональная проверка
Linux proxy, не замер задержки и не доказательство Windows TUN.

`TestLocalServerIP033SharedAddressPolicy` запускает реальный Xray с таблицей
маршрутов из Build(TUN), заменяя только привилегированный TUN-listener обычным
локальным HTTP-входом. Посторонний сайт на IP основного или detour-сервера
подчиняется профилю и личным proxy/block/direct-правилам; после остановки
удалённого ядра proxy-запрос не достигает сайта, а direct продолжает работать.
Проверка Windows-адаптера/маршрутной петли этим не подменяется.

`TestLocalSiteOverrideDecisions` проверяет реальным трафиком приоритет личных
direct/proxy/block над конфликтующим профилем и остановку VPN. Дополнительные
HY2 Salamander/настоящая смена портов/pin+insecure регрессии и сравнительный
localhost-замер сохранены в `research/hy2-advanced-20261224/hy2-delivery`
в папке проекта. Нативный leaf-pin проверяет сам сертификат вместо CA/имени,
это явно отражается в `Server.notes`; он не является CA+pin.
