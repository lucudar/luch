# Луч: интерфейс (Svelte 5 + TypeScript + Vite)

Фронтенд Wails v3 приложения. Работает в двух режимах:

- **Wails**: если есть `window._wails`, вызовы идут в Go-сервис `App` через `@wailsio/runtime`
  (`Call.ByName("<пакет>.App.<Метод>")`). Имя сервиса по умолчанию `luch/internal/app.App`,
  меняется переменной `VITE_APP_SERVICE` при сборке. События: `status`, `probe`, `subscriptions`, `log`.
- **Mock**: в обычном браузере или с `?mock=<сценарий>`. Сценарии покрывают все состояния контракта:
  `empty` (первый запуск), `off`, `connecting`, `on`, `switching`, `error` (+ `&step=sub|server|core|net|check`),
  `blocked` (kill switch держит сеть закрытой), `notice` (подключено, есть заметка `Status.notice`). Ещё параметры: `&page=home|servers|settings` (старые `subs`, `routing`, `logs` тоже работают),
  `&tab=main|routing|logs` (вкладка Настроек), `&theme=light|dark`, `&still` (заморозить счётчики), `&clip=<текст>` (что «лежит» в буфере),
  `&nolabel` (без метки mock, для снимков), `&mode=tun` (mock стартует с настройками свежей установки, то есть с системным прокси; так включается TUN).

## Команды
```
npm install
npm run dev        # http://localhost:5173/?mock=on
npm run check      # svelte-check (типы)
npm test           # тесты чистых функций (node --test)
npm run build      # dist/: его встраивает Wails
npm run build:mock && npx vite preview --outDir dist-mock --port 4173 & npm run shots -- ../shots/v2   # снимки
npm run flow       # сквозной сценарий на mock (нужен тот же preview)
```

## Что ждёт от Go-стороны
- Методы и типы ровно из CONTRACT.md / `internal/model` (json-имена из model.go).
- `Status.step`: код шага: `sub`, `server`, `core`, `net`, `check`. По нему главный экран рисует цепочку
  подключения и предлагает следующий шаг. Неизвестный код тоже показывается, просто без подсветки шага.
- `Status.error`: причина по-русски, одной-двумя фразами, без URL и ключей.
- `Status.netBlocked`: kill switch держит сеть закрытой: показывается красная плашка с «Переподключиться»
  и «Отключить и открыть интернет».
- `Status.notice`: спокойная заметка (не ошибка), показывается строкой под статусом.
- Необязательный `GetProbes() []Probe`: последние пробы при старте; без него список заполнится после «Проверить все»
  или из событий `probe`. `ProbeAll` может вернуть `[]Probe` или ничего (тогда хватает событий).
- `GetLogs(n)`: массив `{at, level, source, text}` или просто строк. `ListProcesses()`: `{name, path}` или строки.

## Устройство
- `src/lib/api/`: интерфейс `Api`, адаптер Wails, mock.
- `src/lib/store.svelte.ts`: состояние приложения на рунах.
- `src/lib/format.ts`, `diagnose.ts`, `routing.ts`: чистые функции, покрыты тестами в `tests/`.
- `src/pages/`: экраны (Home, Servers, Settings с вкладками Routing и Logs), `src/lib/ui/`: общие элементы.
- `src/lib/flags/`: круглые флаги SVG (flag-icons, MIT, `NOTICE.md`).
- `scripts/live.mjs`: живой прогон с движком; читает состояние из `.top[data-word]`, переходит по разделам через верхнюю панель и вкладки Настроек.
- Дизайн: см. `DESIGN.md`.
- `Probe.fragment`: сервер в этой сети работает только с фрагментацией TLS; в списке серверов помечен «с фрагментацией».
