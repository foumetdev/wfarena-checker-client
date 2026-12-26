# WFARENA Checker (Open-Source Client)

Открытый исходный код консольного клиента **WFARENA Checker** (`wfarena-checker.exe`) для добровольных диагностических проверок ПК на платформе [WFARENA](https://wfarena.ru).

Репозиторий содержит **100% исходного кода клиента** и публичный [GitHub Actions workflow](.github/workflows/build.yml), который собирает официальный `.exe` прямо на серверах GitHub и публикует контрольную сумму `SHA256SUMS.txt` в [Releases](../../releases).

---

## Что утилита делает и чего НЕ делает

- **Только чтение (read-only):** не устанавливает драйверов ядра, не создаёт служб, не прописывается в автозагрузку, не меняет реестр и не оставляет файлов в системе после закрытия окна.
- **Без доступа к личным данным:** не читает личные папки, документы, фотографии, куки/пароли браузеров, переписки (Telegram/Discord/VK), буфер обмена и экран.
- **Маскирование пути пользователя (152-ФЗ):** имя учётной записи Windows автоматически заменяется на `%USERPROFILE%` на вашем ПК **до** формирования JSON ([`PathMasker.cs`](Wfarena.Probe/Probes/PathMasker.cs)).
- **Обезличенный HWID:** на сервер уходит только необратимый SHA-256 хеш оборудования, без сырых серийных номеров ([`HwidCollector.cs`](Wfarena.Probe/Probes/HwidCollector.cs)).
- **Не трогает игру и античит:** [`GameGuard.cs`](Wfarena.Probe/Probes/GameGuard.cs) жёстко запрещает открывать дескрипторы процессов Warface и MRAC и требует закрыть игру перед запуском.
- **Один сетевой запрос:** только один `POST https://wfarena.ru/api/v1/pc-checks/submit` с JSON-отчётом — и только после того, как вы вручную введёте согласие `ДА` и одноразовый код.

---

## Как проверить безопасность самостоятельно (не веря на слово)

### 1. Проверить собираемый отчёт вообще без интернета (`--dry-run`)
Запустите в командной строке (можно с отключённым интернетом):
```powershell
wfarena-checker.exe --dry-run --out report.json
```
В этом режиме клиент **ничего никуда не отправляет**, а сохраняет 100% собираемого JSON в `report.json` рядом с собой. Откройте файл в Блокноте и проверьте каждую строчку.

### 2. Сверить SHA-256 с публичной сборкой GitHub Actions
Каждый релиз собирается автоматически из этого открытого кода на чистом раннере `windows-latest` в GitHub Actions:
```powershell
certutil -hashfile wfarena-checker.exe SHA256
```
Сравните полученный хеш с файлом `SHA256SUMS.txt` в соответствующем релизе на GitHub и с файлом, скачанным с `wfarena.ru`.

### 3. Собрать `.exe` самостоятельно из этих исходников
Требуется [.NET 9 SDK](https://dotnet.microsoft.com/download/dotnet/9.0) и Windows x64:
```powershell
# Обычная сборка .NET 9:
dotnet build Wfarena.Checker.sln -c Release

# Точно такая же NativeAOT single-file сборка, как в релизе (нужны C++ Build Tools):
dotnet publish Wfarena.Checker/Wfarena.Checker.csproj `
  -c Release -r win-x64 -p:PublishAot=true -p:StripSymbols=true -p:OptimizationPreference=Size -o dist
```

---

## Почему Windows SmartScreen и браузер показывают предупреждение?

У файла пока нет платной цифровой подписи Microsoft (EV Code Signing Certificate). Windows SmartScreen автоматически выводит предупреждение *«Неизвестный издатель»* для любого неподписанного `.exe`. Проверить подлинность и безопасность файла можно по открытому исходному коду выше, контрольной сумме SHA-256 из GitHub Releases и режиму `--dry-run`.

---

## Карта исходного кода (13 файлов)

| Файл | Назначение |
| --- | --- |
| [`Wfarena.Checker/Program.cs`](Wfarena.Checker/Program.cs) | Точка входа CLI, запрос согласия (`ДА`), аргументы `--dry-run`/`--out`, один `POST` на `wfarena.ru` |
| [`Wfarena.Checker/app.manifest`](Wfarena.Checker/app.manifest) | Манифест Windows (`highestAvailable` — позволяет запуск и с правами админа, и без них в ПК-клубе) |
| [`Wfarena.Probe/PcCheckRunner.cs`](Wfarena.Probe/PcCheckRunner.cs) | Оркестратор всех read-only проверок |
| [`Wfarena.Probe/Models/PcCheckReport.cs`](Wfarena.Probe/Models/PcCheckReport.cs) | Полная схема JSON-отчёта (всё, что может быть отправлено) |
| [`Wfarena.Probe/Probes/GameGuard.cs`](Wfarena.Probe/Probes/GameGuard.cs) | Защита от обращения к процессам Warface и MRAC |
| [`Wfarena.Probe/Probes/PathMasker.cs`](Wfarena.Probe/Probes/PathMasker.cs) | Маскирование `%USERPROFILE%` на стороне клиента до отправки |
| [`Wfarena.Probe/Probes/HwidCollector.cs`](Wfarena.Probe/Probes/HwidCollector.cs) | Расчёт необратимого SHA-256 хеша железа |
| [`Wfarena.Probe/Probes/SystemIntegrityProbe.cs`](Wfarena.Probe/Probes/SystemIntegrityProbe.cs) | Проверка Secure Boot, TestSigning, HVCI, Kernel DMA Protection, аптайма ОС |
| [`Wfarena.Probe/Probes/HardwareDeviceProbe.cs`](Wfarena.Probe/Probes/HardwareDeviceProbe.cs) | Чтение списка PCIe, USB/HID, ранее отключённых устройств и фильтров ввода мыши/клавиатуры |
| [`Wfarena.Probe/Probes/DriverProcessProbe.cs`](Wfarena.Probe/Probes/DriverProcessProbe.cs) | Список загруженных драйверов и процессов с проверкой цифровых подписей |
| [`Wfarena.Probe/Probes/AuthenticodeVerifier.cs`](Wfarena.Probe/Probes/AuthenticodeVerifier.cs) | Проверка Authenticode-подписей (WinVerifyTrust) |
| [`Wfarena.Probe/Probes/ExecutionTracesProbe.cs`](Wfarena.Probe/Probes/ExecutionTracesProbe.cs) | Чтение системных журналов запусков (BAM, Prefetch, USB-история, факты очистки Event Log) |
| [`Wfarena.Probe/Probes/ShimCacheProbe.cs`](Wfarena.Probe/Probes/ShimCacheProbe.cs) | Чтение AppCompatCache (ShimCache) |

---

## Лицензия

[MIT](LICENSE)
