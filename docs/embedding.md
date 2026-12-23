# Подключение из программы на Blood

[Пример embed](../examples/embed/src/main.blood) — отдельный пакет в [workspace](../workspace.blood), который зависит от BloodLog по локальному пути. Вызовы выполняются в том же процессе. Внешнему приложению не нужно запускать `bloodlog.main` или формировать аргументы командной строки.

```sh
make bootstrap
make
.local/toolchain/blood build embed.main -o build/embed
./build/embed
# Для второго варианта с VRL
make verify-embed
```

В [манифесте примера](../examples/embed/package.blood) зависимость `Dep { name: "bloodlog", source: .Path { path: "../.." }, allow_ffi: true }` указывает на корень репозитория. Разрешение FFI относится к пакету с локальными загрузчиками на C. Обычному потоку без VRL для сборки достаточно Blood и Clang. Модули VRL и EVTX не загружаются при компиляции предиката.

### Отдельное приложение

Локальная зависимость `.Path` в [Blood 0.0.19](https://github.com/anomalyco/blood/blob/v0.0.19/docs/guide/packages.md) требует общего рабочего пространства. Например, для каталогов `service/` и `bloodlog/` в их общем родительском каталоге нужен такой `workspace.blood`.

```blood
Workspace { members: ["service", "bloodlog"] }
```

В `service/package.blood` укажите `Dep { name: "bloodlog", source: .Path { path: "../bloodlog" }, allow_ffi: true }`. Путь отсчитывается от каталога приложения. В пустом проекте с единственной зависимостью от BloodLog можно взять его `package.lock`. В существующем рабочем пространстве обновите общий файл зависимостей через `blood pkg lock`. Сборку запускайте из общего корня. Например, для копии пакета `examples/embed` в `service/` подойдут `blood pkg fetch`, `blood check embed`, `blood test embed` и `blood build embed.main -o ./client`.

## Предикат и состояние

```blood
let rule = bloodlog.Matcher.compile("data.score>=8")?
let record = std.json.Doc.parse(r#"{"data":{"score":9}}"#)?
let matched = rule.matches(record.root())
```

Для обработки нескольких пакетов используйте один [Engine](../src/core.blood). Код ниже находится внутри функции с `needs { std.sys.Stdio } fails { bloodlog.Problem, std.sys.IoError }`.

```blood
let opts = bloodlog.EngineOptions { predicate: "event=failure", watermark: "2s", cooldown: "10s" }
let engine = bloodlog.Engine.new(.Threshold { by: "user", within: "1m", count: 2 }, opts)?
engine.push(r#"{"ts":12,"user":"ann","event":"failure"}"#)?
engine.push(r#"{"ts":11,"user":"ann","event":"failure"}"#)?
let stats = bloodlog.Engine.finish(move engine)?
```

Из-за допуска в две секунды оба события остаются в буфере до `finish`. Корреляция имеет `first_row=2` и `last_row=1`. Порядок исходных позиций сохраняется и при переупорядочении по времени.

- `Analysis.Events` применяет предикат и проекцию. `Analysis.Sigma` принимает текст YAML с одним или несколькими правилами. `Analysis.SigmaWindow` также принимает отдельный YAML корреляции.
- `Analysis.Threshold` и `Analysis.Sequence` отвечают за порог и пару условий. `Analysis.ProcessTree` возвращает по записи на процесс со ссылкой на родителя.
- Передавайте в `push` полные нормализованные объекты NDJSON. Пакет заканчивается на границе записи, последний LF необязателен. Предел одной записи — 8 МиБ, всего пакета — 8 МиБ плюс байт перевода строки. Поток однопоточный, состояние живёт до `finish`. Для независимого потока создайте новый экземпляр.
- Приложение выбирает реализацию `std.sys.Stdio`. Результаты поступают в неё фрагментами NDJSON, включая промежуточную выдачу после `push`. `stats()` даёт текущие счётчики, `finish(move engine)` освобождает отложенные события, завершает вывод и возвращает итоговые счётчики. После ошибки продолжение запрещено.
- Файловые декодеры, разбиение на параллельные участки, SQL, HTML и форматы для BloodDB доступны через CLI. Пакетный интерфейс рассчитан на уже подготовленный поток. Он пока экспериментальный.

## VRL внутри приложения

[Engine.run_vrl](../src/core_vrl.blood) принимает новый экземпляр движка, `VrlProgram` и функцию получения очередного пакета. В `root` передайте абсолютный путь к доверенной сборке с `build/libbloodlog_vrl`. Внешняя функция предоставляет `std.sys.Fs`, `std.sys.Stdio` и `bloodlog.VrlRuntime`. Функция получения данных возвращает `.Some(строка)` либо `.None` для завершения.

Программы `remap`, `predicate` и список `InlineRule { id, code }` компилируются один раз. Условие и детекты работают в режиме чтения. Отдельные детекты разрешены для `.Events`, преобразование и фильтр можно использовать и перед Sigma или корреляцией. Выход из `run_vrl` освобождает нативный контекст, в том числе при ошибке ввода или вывода. Конкретный вызов и проверка счётчиков показаны в функции `remap` [примера](../examples/embed/src/main.blood).

[Тесты потребителя](../examples/embed/src/consumer_tests.blood) используют `std.sys.Stdio.Capture` и проверяют предикат, проекцию, YAML-окно, сохранение родителя в другой порции данных, завершение потока и отказ после ошибки.
