# Луч: интерфейс (Svelte 5 + TypeScript + Vite)

Фронтенд Wails v3 приложения (Луч 0.3.0: разделы в меню слева). Работает в двух режимах:

- **Wails**: если есть `window._wails`, вызовы идут в Go-сервис `App` через `@wailsio/runtime`
  (`Call.ByName("<пакет>.App.<Метод>")`). Имя сервиса по умолчанию `luch/internal/app.App`,
  меняется переменной `VITE_APP_SERVICE` при сборке. События: `status`, `probe`, `subscriptions`, `log`, `import-request`.
- **Mock**: в обычном браузере или с `?mock=<сценарий>`. Сценарии покрывают все состояния контракта:
  `empty` (первый запуск), `off`, `connecting`, `on`, `switching`, `error` (+ `&step=sub|server|core|net|check`),
  `blocked` (kill switch держит сеть закрытой), `notice` (подключено, есть заметка `Status.notice`), `needadmin` (TUN без прав,
  `&uac=deny` отклоняет запрос Windows), `import` (ссылка из браузера ждёт согласия). Ещё параметры: `&page=home|servers|routing|stats|settings|logs`
  (старые `subs`, `&tab=main|routing|logs` тоже работают), `&admin=1` (права администратора есть), `&many=600` (большая подписка для замеров),
  `&fast` (20 событий status в секунду), `&theme=light|dark`, `&still` (заморозить счётчики), `&clip=<текст>` (что «лежит» в буфере),
  `&nolabel` (без метки mock, для снимков), `&mode=tun` (mock стартует с настройками свежей установки, то есть с системным прокси; так включается TUN).

## Команды
```
npm install
npm run dev        # http://localhost:5173/?mock=on
npm run check      # svelte-check (типы)
npm test           # тесты чистых функций (node --test)
npm run build      # dist/: его встраивает Wails
npm run build:mock && npx vite preview --outDir dist-mock --port 4173 & npm run shots -- ../../shots/v3   # снимки 944x600 и 864x560
npm run flow       # сквозной сценарий на mock (нужен тот же preview)
node scripts/perf.mjs 600   # замер производительности на 600 серверах (тот же preview)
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
- `Status.needAdmin`: TUN выбран, прав нет. Главная задаёт вопрос: «Перезапустить от администратора» (`RestartAsAdmin(serverID)`)
  или «Подключиться через прокси». Ошибка `RestartAsAdmin` (отказ в UAC) показывается своим текстом, окно работает дальше.
  Ошибка шага `net` в TUN при `IsAdmin() == true` не просит подтвердить запрос Windows: права уже есть.
- 0.3.0: `ProbeServer(id)`, `CheckSites()`, `GetUsage(days)`, `ImportImage(dataURL)`, `ConfirmImport(id, accept)`, `IsAdmin()`;
  поля `Settings.siteRules/favorites/hyUpMbps/hyDownMbps/runAsAdmin/handleLinks/notify`, `Server.core/notes`.
- `GetLogs(n)`: массив `{at, level, source, text}` или просто строк. `ListProcesses()`: `{name, path}` или строки.

## Устройство
- `src/lib/api/`: интерфейс `Api`, адаптер Wails, mock.
- `src/lib/store.svelte.ts`: состояние приложения на рунах.
- `src/lib/format.ts`, `diagnose.ts`, `routing.ts`, `servers.ts` (поиск, фильтр, порядок), `sites.ts` (свои правила, проверка сайтов),
  `usage.ts` (статистика): чистые функции, покрыты тестами в `tests/`.
- `src/pages/`: экраны (Home, Servers, Settings с вкладками Routing и Logs), `src/lib/ui/`: общие элементы.
- `src/lib/flags/`: круглые флаги SVG (flag-icons, MIT, `NOTICE.md`).
- `scripts/live.mjs`: живой прогон с движком; читает состояние из `.top[data-word]`, переходит по разделам через верхнюю панель и вкладки Настроек.
- Дизайн: см. `DESIGN.md`.
- `Probe.fragment`: сервер в этой сети работает только с фрагментацией TLS; в списке серверов помечен «с фрагментацией».
