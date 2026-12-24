# singconf

Конфиг адаптера для официального **sing-box 1.14.11** (отдельный процесс,
GPL-код не копируется и не линкуется). Xray остаётся главным ядром:
маршрутизация, DNS приложений, TUN и счётчики остаются на нём.

## Шов

```go
Build(Input{
    Server: server, Settings: settings,
    SocksPort: port, User: user, Pass: password,
    BindInterface: physicalInterface, ServerIP: resolvedBeforeTun,
}) ([]byte, error)

Bridge(server, port, user, password) (model.Server, error)
Notes(server, settings) []string
```

- SOCKS слушает только `127.0.0.1` и всегда требует пароль.
- `Bridge` заменяет только Xray-outbound локальным SOCKS, сохраняя исходный
  endpoint для исключений TUN. Полный конфиг провайдера удаляется из моста.
- В TUN физический интерфейс определяет движок **до** старта TUN. Build
  отказывает без него, использует `route.default_interface` и `bind_interface`,
  но не опасное после старта `auto_detect_interface`.
- Имя VPN-сервера движок разрешает **до** изменения DNS/WFP и передаёт
  `ServerIP`. Build подставляет IP для соединения, сохраняя исходное SNI/имя
  проверки TLS. В TUN доменный endpoint без заранее разрешённого IP отклоняется.
  WFP-защита DNS Xray не позволяет полагаться на DNS-запросы второго процесса.
- Импортируются самостоятельные outbounds, а не чужие listeners, маршруты,
  API, пути к файлам, сетевые интерфейсы или цепочки `detour`.
- Hysteria 1 требует скорости: настройки человека → параметры подписки →
  объявленные запасные **20 Мбит/с вверх, 50 вниз**. Они не являются замером
  линии. Для Hysteria 2 без подсказок остаётся BBR, без выдуманного Brutal.
  **HY1 пока закрыт через `Server.Unsupported` в парсере:** выявлено зависание
  большой передачи, короткий удачный тест не считается поддержкой. Снятие
  этого ограничения требует 557056 Б TCP в обе стороны и 1232 Б UDP с
  официальным сервером Hysteria 1.3.5; диагностика сохраняется отдельно.
- VLESS/VMess/Trojan с TLS получают `Fingerprint` через `tls.utls` и
  `Fragment=on` через `tls.fragment` на настоящем удалённом транспорте, а не
  на plaintext-мосте. `Notes` сообщает ограничения для остальных протоколов.
- Проверка TLS не ослабляется конфигуратором. Явный `insecure` из подписки
  сохраняется парсером с заметкой. Pin SPKI sing-box — не pin всего
  сертификата HY2; один в другой не переводится.
- ShadowTLS без внутреннего прокси, внешние процессы-плагины и непереносимые
  зависимости не выдаются за полноценный сервер.

## Проверки

```sh
go test -race ./internal/singconf ./internal/routing ./internal/xrayconf
SINGBOX_BIN=/path/sing-box XRAY_BIN=/path/xray \
    go test -v ./internal/singconf ./internal/xrayconf
```

Без переменных с бинарниками обычные unit-тесты не скачивают ядра и не
подключаются к внешним VPN. Конфиги дополнительно проходят `sing-box check -c`
и `xray run -test`. Opt-in интеграция поднимает собственные loopback-серверы,
CA, TCP target и UDP echo, проверяет полезную нагрузку и отказы; это **не**
проверка настоящего Windows TUN/WFP, WAN, потерь или обхода конкретного ISP.
