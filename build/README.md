# Движок и сборка: как собрать и проверить

## Windows x64 portable .zip (из Linux, без Windows и CGO)
```
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0
build/build-windows.sh          # -> ../release/Luch-<VERSION>-windows-x64-portable.zip (+ .sha256)
```
Скрипт: `npm ci && npm run build` во `frontend/`, ресурсы exe (иконка, manifest asInvoker, версия)
через `wails3 generate syso`, `GOOS=windows go build -H windowsgui`, Xray-core из официального
релиза (версия из `internal/brand`) с проверкой SHA2-256 по `.dgst`, затем zip.
В zip: `Luch.exe`, `core/xray.exe`, `core/wintun.dll`, лицензии Xray и Wintun, `README-RU.txt`, пустая `data/`.
Геобазы в zip не кладутся: при первом подключении движок качает их через VPN (CONTRACT.md).

## Тесты
```
go test -race ./internal/...                                   # всё, без внешних бинарников
XRAY_BIN=/path/xray XRAY_GEO_DIR=/path/roscomvpn go test -v ./internal/app   # сквозные с локальными Xray
GOOS=windows go test -c ./internal/app && \
  XRAY_BIN='Z:\path\xray.exe' XRAY_GEO_DIR='Z:\path\geo' wine app.test.exe -test.v   # те же под Wine 11
```
`TestEndToEndFreezeAndAutoSwitch`: подписка с локального HTTP → 3 локальных сервера Xray
(A Reality за «замораживателем», B XHTTP+TLS, C Reality) → авто выбирает A по реальной загрузке →
A начинает замораживать каждое соединение после 16 КБ → монитор дважды видит frozen → движок сам
уходит на B (другой транспорт), а не на C (тот же Reality) → трафик идёт; падение ядра с kill switch
закрывает сеть до перезапуска; без kill switch прокси возвращается сразу; «Отключить» всё восстанавливает;
диагностика и журнал без UUID, ключей и URL подписки.
`TestFirstRunGeoThroughTunnel`: первый запуск без геобаз → notice → базы качаются через туннель →
`xray run -test` → перезапуск с профилем.
