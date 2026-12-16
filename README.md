<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero-dark.svg"><img src="assets/readme/hero-light.svg" width="100%" alt="WardYou — локальный сканер безопасности"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/features-dark.svg"><img src="assets/readme/features-light.svg" width="100%" alt="Возможности WardYou"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/stack-dark.svg"><img src="assets/readme/stack-light.svg" width="100%" alt="Архитектура WardYou"></picture>

[Автор](https://github.com/lilium-png) · [AncorOS](https://github.com/lilium-png/AncorOS) · [Профиль](https://github.com/lilium-png)

</div>

# WardYou

Полностью локальный оффлайн-сканер безопасности и аудитор системы для Windows.
Ни один модуль не выполняет сетевых запросов: нет облачных API, телеметрии,
обновлений по сети и внешних серверов. Flutter отвечает только за интерфейс,
вся файловая логика, хеширование, эвристика, аудит и шифрование живут в Rust.

## Возможности

- **Сканирование** — SHA-256, энтропия Шеннона, локальные подписи и текстовые маркеры.
- **Аудит системы** — процессы и автозагрузка Windows в режиме только чтения.
- **Карантин** — AES-256-GCM, манифест и восстановление с проверкой хеша.
- **Локальные правила** — одобрение файлов, ложные детекты и разрешения по пути.
- **Ноль сети** — никаких облачных API, телеметрии и внешних серверов.

## Структура проекта

```
WardYou/
├── pubspec.yaml                      # Flutter-зависимости (FRB v2, provider, intl)
├── analysis_options.yaml
├── flutter_rust_bridge.yaml          # конфиг кодогенератора FRB v2
├── lib/
│   ├── main.dart                     # точка входа, выбор API (демо / нативный)
│   ├── app.dart                      # MaterialApp, провайдер состояния
│   ├── core/
│   │   ├── models.dart               # Dart-зеркала структур Rust
│   │   ├── wardyou_api.dart          # абстрактный контракт движка
│   │   └── wardyou_service.dart      # ChangeNotifier: состояние всего UI
│   ├── src/
│   │   ├── api.dart                  # ГЕНЕРИРУЕТСЯ FRB: Dart-обёртки Rust-функций
│   │   ├── models.dart               # ГЕНЕРИРУЕТСЯ FRB: структуры и перечисления
│   │   ├── frb_generated.dart        # ГЕНЕРИРУЕТСЯ FRB: entrypoint WardyouCore
│   │   ├── frb_generated.io.dart     # ГЕНЕРИРУЕТСЯ FRB (desktop/Web)
│   │   ├── frb_generated.web.dart    # ГЕНЕРИРУЕТСЯ FRB
│   │   └── bridge/
│   │       ├── api_provider.dart     # переключатель демо/нативного режима
│   │       ├── real_api.dart         # адаптер FRB-Stream → чистые Dart-модели
│   │       └── demo_api.dart         # оффлайн-имитация для разработки UI
│   ├── screens/
│   │   ├── home_screen.dart          # оболочка, навигация, статус, баннер ошибок
│   │   ├── splash_screen.dart        # анимированный сплеш на CustomPainter
│   │   ├── overview_view.dart        # быстрое/выборочное сканирование, прогресс, угрозы
│   │   ├── audit_view.dart           # процессы и автозагрузка с подсветкой
│   │   ├── quarantine_view.dart      # восстановление и удаление
│   │   └── rules_view.dart           # управление локальными правилами разрешений
│   ├── theme/app_theme.dart          # Material 3, тёмная тема, тональные карточки
│   └── widgets/common.dart           # SectionCard, StatTile, ThreatTile и т.д.
├── rust/
│   ├── Cargo.toml
│   ├── signatures.example.txt        # пример пользовательского списка хешей
│   ├── src/
│   │   ├── lib.rs                    # модули, guard «без сетевых зависимостей»
│   │   ├── api.rs                    # единственная точка входа для FRB
│   │   ├── allowlist.rs              # локальные правила: одобрить / ложный / разрешить
│   │   ├── models.rs                 # контракты данных + #[frb]
│   │   ├── state.rs                  # AtomicBool отмены, блокировки, OnceLock
│   │   ├── scanner.rs                # walkdir + rayon + SHA-256 + стриминг
│   │   ├── entropy.rs                # энтропия Шеннона
│   │   ├── signatures.rs             # локальный список хешей и текстовых маркеров
│   │   ├── audit.rs                  # sysinfo + winreg (только чтение)
│   │   ├── quarantine.rs             # AES-256-GCM, манифест, восстановление
│   │   └── frb_generated.rs          # ГЕНЕРИРУЕТСЯ FRB: FFI-клей и codec
│   └── target/
├── rust_builder/                     # cargokit: сборка Rust внутри Flutter-билда
├── windows/runner/                   # Flutter Windows runner + cargokit CMake
├── tools/generate_bridge.ps1         # обход бага FRB 2.13 с \\?\ путями на Windows
└── test/widget_test.dart             # smoke-тест UI без Rust
```

## Запуск

### Демо-режим (без компиляции Rust)

```powershell
flutter pub get
flutter run -d windows
```

Приложение сразу откроется с имитацией сканирования — удобно проверять UI.
Демо-режим включается по умолчанию.

### Нативный режим (реальное Rust-ядро)

Мост и cargokit-интеграция уже сгенерированы и лежат в репозитории. Если вы
меняли сигнатуры в `rust/src/api.rs`, пересоздайте мост:

```powershell
cargo install flutter_rust_bridge_codegen --version 2.13.0 --locked
./tools/generate_bridge.ps1
flutter run -d windows --dart-define=wardyou.native=true
```

Скрипт нужен из-за бага FRB 2.13.0 на Windows: он каноникализирует каталог
крейта префиксом `\\?\`, но оставляет `--rust-output` без префикса, из-за чего
обычный `flutter_rust_bridge_codegen generate` падает с `prefix not found`.

`generate` перезаписывает `lib/src/{api,models,frb_generated*}.dart` и
`rust/src/frb_generated.rs`. Адаптер `lib/src/bridge/real_api.dart` написан под
реальный API FRB v2 (`Stream<T>` вместо `StreamSink<T>` в Dart), поэтому UI
менять не нужно. Для полной сборки:

```powershell
flutter build windows --dart-define=wardyou.native=true
```

Проверка ядра отдельно от UI:

```powershell
cargo test --manifest-path rust/Cargo.toml
flutter analyze
```

## Модули MVP

### `scanner`
- Рекурсивный обход `walkdir`, символические ссылки не разыменовываются.
- Параллельная обработка `rayon`; отмена через `AtomicBool` проверяется между файлами.
- Один проход по файлу: SHA-256 и выборка байт для эвристик одновременно.
- Стриминг `StreamSink<ScanEvent>`: фаза, текущий файл, счётчики, скорость, находки.
  События прогресса троттлятся (~120 мс), чтобы не завалить UI из 16 потоков.
- Access Denied, исчезнувшие файлы и ошибки перечисления считаются и
  параллельно сообщаются в UI, но не прерывают сканирование.
- Локальные правила: пользовательский список хешей из `signatures.txt`,
  стандартный EICAR-хеш и текстовые маркеры (PowerShell -enc, injection API,
  строки автозапуска).
- Энтропия Шеннона для `.exe`/`.dll`: порог 7.4 бит/байт — сигнал упаковки/шифрования.

### `system_audit`
- `sysinfo`: PID, имя, путь executables, RSS-память. Необычные папки
  (`Temp`, `AppData\Roaming`, `ProgramData`, `Users\Public`, `Downloads`)
  подсвечиваются; executions вне trusted-каталогов тоже помечаются.
- `winreg` (только Windows): `HKCU/HKLM ...\Run` и `RunOnce`, включая Wow6432Node.
  Нечитаемые ключи пропускаются и отображаются в примечании, а не как crash.
- Ни один процесс не завершается, ни один ключ реестра не меняется.

### `quarantine`
- `%APPDATA%\WardYou\key.bin` — локальный 32-байтный ключ (создаётся один раз).
- `%APPDATA%\WardYou\quarantine\<uuid>.ward` — `MAGIC | nonce(12) | AES-256-GCM`.
- `manifest.json` — исходный путь, причина, время, SHA-256, имя блоба и nonce.
- Перед удалением оригинала выполняется шифрование и контрольный расшифровывающий
  проход; при ошибке удаления операция откатывается.
- Восстановление сверяет SHA-256 расшифрованных байт и не перезаписывает
  существующий файл.

## Действия с находками

В меню карточки обнаруженной угрозы доступны четыре локальных действия:

- **Одобрить на устройстве** — создаёт правило по SHA-256; файл с этим хешем
  больше не будет попадать в список угроз ни в какой папке.
- **Ложный детект** — правило с причиной «ложное срабатывание», тоже по SHA-256.
- **Разрешить** — правило по конкретному пути, без привязки к содержимому.
- **Удалить** — удаляет файл с диска только после диалога подтверждения;
  Rust перепроверяет SHA-256 и отказывается трогать системные каталоги.

Правила хранятся в `%APPDATA%\WardYou\allowlist.json`, управляются на вкладке
«Правила» и учитываются сканером при каждом запуске. Количество подавленных
правил отображается в сводке сканирования.

## Ограничения MVP

Эвристика энтропии и текстовые маркеры — это сигналы, а не приговор: возможны
ложные срабатывания на упакованных легитимных программах. Решение о карантине
всегда остаётся за пользователем. Антивирусная база ограничена встроенным EICAR и
пользовательским файлом подписей — это осознанный оффлайн-компромисс.
