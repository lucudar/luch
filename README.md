# Luch

Клиент VPN-подписок для Windows (Go + Wails v3 + Svelte). Ядра — официальные Xray-core и
sing-box отдельными процессами; в репозитории их нет, сборка и проверка скачивают их по
зафиксированной версии и контрольной сумме.

- Сборка portable .zip из Linux: `build/build-windows.sh` (см. `build/README.md`).
- Тесты: `go test -race ./...` (на Linux с `-tags server` для пакета main).
- Проверка на настоящей Windows: Actions → `windows-check` → Run workflow (только вручную).
  Runner работает с правами администратора, поэтому окно UAC и перезапуск из обычного
  режима эта проверка не доказывает.

Закрытый репозиторий, без релизов.
