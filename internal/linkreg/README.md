# Ссылки из браузера

`Classify` не загружает и не расшифровывает ссылки; результат содержит только
вид и имя хоста (без порта, пути, параметров и ключа). Для непрозрачных ссылок
и одиночных серверов хост пуст. Полезную нагрузку не записывайте в журнал.
`FromArgs` принимает `--open LINK`, `--open=LINK` или отдельную ссылку.
Перед добавлением приложение должно запросить согласие человека.

Формы проверены по https://www.happ.su/main/dev-docs.md,
https://www.happ.su/main/dev-docs/routing.md и
https://docs.incy.cc/llms-full.txt:
`add/<https-or-server>`, `import/<https-or-server>`,
`routing/{add,onadd}/<data>`, `routing/off`,
`autorouting/{add,onadd}/<url>`, непрозрачные `crypt`, `crypt1`…`crypt5`.
URL в add/import может быть percent-encoded. Произвольный base64-конфиг
`incy://import/<base64>` пока не классифицируется.

Windows: регистрация только HKCU, существующая чужая HKCU/HKLM-регистрация
сохраняется. Удаление только своего обработчика, сравнение пути без учёта регистра.
Остальные платформы: безопасные пустые операции, все схемы возвращаются skipped.
