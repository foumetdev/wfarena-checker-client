using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Wfarena.Probe;
using Wfarena.Probe.Models;
using Wfarena.Probe.Probes;

namespace Wfarena.Checker;

internal static class Program
{
    private const string DefaultApiBase = "https://wfarena.ru";

    public static async Task<int> Main(string[] args)
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
            // In legacy Windows conhost.exe, InputEncoding = UTF-8 (CP 65001) drops Cyrillic to NUL/empty.
            // Encoding.Unicode switches .NET to ReadConsoleW, reading Cyrillic reliably on all Windows consoles.
            Console.InputEncoding = Console.IsInputRedirected ? Encoding.UTF8 : Encoding.Unicode;
        }
        catch
        {
            // Non-fatal if console handles are unavailable.
        }

        var opts = ParseArgs(args);
        if (opts.ShowHelp)
        {
            PrintUsage();
            return 0;
        }

        var interactive = !opts.AutoConsent && !opts.DryRun && string.IsNullOrEmpty(opts.Code);

        try
        {
            PrintBanner();

            if (!SystemIntegrityProbe.IsElevated())
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[i] Запуск без прав администратора (например, в ПК-клубе) — проверка пройдёт в базовом режиме.");
                Console.ResetColor();
                Console.WriteLine();
            }

            if (!opts.AutoConsent && !AskConsent())
            {
                Console.WriteLine("Проверка отменена пользователем. Никакие данные не собраны.");
                PauseIfInteractive(interactive);
                return 2;
            }

            if (!opts.AllowRunningGame && GameGuard.IsWarfaceRunning())
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine();
                Console.WriteLine("[!] Обнаружен запущенный клиент Warface (Game.exe).");
                Console.WriteLine("    Закройте игру полностью и запустите WFARENA Checker повторно.");
                Console.ResetColor();
                PauseIfInteractive(interactive);
                return 3;
            }

            var code = opts.Code;
            if (!opts.DryRun && string.IsNullOrWhiteSpace(code))
            {
                code = AskCode();
                if (code is null)
                {
                    PauseIfInteractive(interactive);
                    return 4;
                }
            }

            Console.WriteLine();
            Console.WriteLine("Запуск диагностики (только чтение, без вмешательства в систему)...");
            var report = PcCheckRunner.Collect(step => Console.WriteLine($"  [*] {step}"));

            PrintSummary(report);

            if (!string.IsNullOrWhiteSpace(opts.OutPath))
            {
                var json = JsonSerializer.Serialize(report, PcCheckJsonContext.Default.PcCheckReport);
                var fullOut = Path.GetFullPath(opts.OutPath);
                var dir = Path.GetDirectoryName(fullOut);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                await File.WriteAllTextAsync(fullOut, json, new UTF8Encoding(false));
                Console.WriteLine($"Локальная копия JSON сохранена: {fullOut}");
            }

            if (opts.DryRun)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine();
                Console.WriteLine("[OK] Режим --dry-run завершён. Данные в сеть не отправлялись.");
                Console.ResetColor();
                return 0;
            }

            var apiBase = opts.ApiBase.TrimEnd('/');
            var endpoint = $"{apiBase}/api/v1/pc-checks/submit";
            Console.WriteLine();
            Console.WriteLine($"Отправка отчёта на {apiBase}...");

            var (ok, message) = await SubmitReportAsync(endpoint, code!, report);
            if (!ok)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"[Ошибка отправки] {message}");
                Console.ResetColor();
                PauseIfInteractive(interactive);
                return 5;
            }

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine();
            Console.WriteLine($"[OK] {message}");
            Console.WriteLine("Можете закрыть окно и сообщить модератору WFARENA, что проверка завершена.");
            Console.ResetColor();
            PauseIfInteractive(interactive);
            return 0;
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine();
            Console.WriteLine($"[Критическая ошибка] {ex.Message}");
            Console.ResetColor();
            PauseIfInteractive(interactive);
            return 1;
        }
    }

    private static bool AskConsent()
    {
        Console.Write("Вы согласны выполнить одноразовую диагностику и отправить отчёт модератору? (ДА / Y / 1 — согласие, НЕТ — отмена): ");
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var raw = Console.ReadLine();
            if (raw is null) return false;

            var answer = SanitizeInput(raw).ToUpperInvariant();
            if (answer is "ДА" or "Д" or "YES" or "Y" or "1" or "+" or "LF" or "L")
                return true;

            if (answer is "НЕТ" or "Н" or "NO" or "N" or "0" or "-" or "YTN")
                return false;

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write("Не распознал ответ. Введите ДА (или Y / 1) для согласия, либо НЕТ (или N) для отмены: ");
            Console.ResetColor();
        }

        return false;
    }

    private static string? AskCode()
    {
        Console.WriteLine();
        Console.Write("Введите одноразовый код от модератора (например, WF-ABCD-1234): ");
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var raw = Console.ReadLine();
            if (raw is null) return null;

            var code = SanitizeInput(raw).ToUpperInvariant();
            if (code is "НЕТ" or "ВЫХОД" or "EXIT" or "QUIT")
                return null;

            if (code.Length >= 8)
                return code;

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write("Код слишком короткий (нужен вид WF-XXXX-XXXX). Повторите ввод или введите ВЫХОД: ");
            Console.ResetColor();
        }

        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine("[Ошибка] Код проверки слишком короткий. Запросите код у модератора WFARENA.");
        Console.ResetColor();
        return null;
    }

    private static string SanitizeInput(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw)
        {
            if (ch != '\0' && ch != '\uFEFF' && !char.IsControl(ch))
                sb.Append(ch);
        }

        return sb.ToString().Trim();
    }

    private static void PrintBanner()
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("================================================================");
        Console.WriteLine($"  WFARENA Checker v{PcCheckRunner.CheckerVersion} — добровольная диагностика ПК");
        Console.WriteLine("================================================================");
        Console.ResetColor();
        Console.WriteLine();
        Console.WriteLine("Что проверяет программа (только чтение, без драйверов ядра):");
        Console.WriteLine("  - параметры целостности Windows (Secure Boot, Test Signing, HVCI, аптайм);");
        Console.WriteLine("  - список подключённых PCIe и USB/HID устройств;");
        Console.WriteLine("  - цифровые подписи загруженных драйверов и запущенных процессов;");
        Console.WriteLine("  - системные метаданные BAM, ShimCache, Prefetch, истории USB и очистки журналов;");
        Console.WriteLine("  - обезличенный SHA-256 хеш оборудования (HWID).");
        Console.WriteLine();
        Console.WriteLine("Что программа НЕ собирает и НЕ делает:");
        Console.WriteLine("  - НЕ читает личные файлы, браузеры, пароли, буфер обмена и экран;");
        Console.WriteLine("  - НЕ обращается к памяти Warface и НЕ загружает драйверы ядра;");
        Console.WriteLine("  - автоматически маскирует имя пользователя Windows (%USERPROFILE%).");
        Console.WriteLine();
    }

    private static void PrintSummary(PcCheckReport report)
    {
        var unsignedDrivers = report.Drivers.Count(d => d.Signed == false);
        Console.WriteLine();
        Console.WriteLine("--- Краткая сводка (уходит модератору) ---");
        Console.WriteLine($"  ОС:                 {report.System.OsCaption} (сборка {report.System.OsBuild})");
        Console.WriteLine($"  Права админа:       {(report.Elevated ? "Да" : "Нет (часть следов недоступна)")}");
        Console.WriteLine($"  Аптайм системы:     {report.System.UptimeMinutes} мин.");
        Console.WriteLine($"  HWID (SHA-256):     {report.HwidHash[..12]}... (обезличенный хеш)");
        Console.WriteLine($"  PCIe / USB-HID:     {report.PcieDevices.Count} / {report.UsbHidDevices.Count} (откл. ранее: {report.RemovedDevices.Count})");
        Console.WriteLine($"  Мыши / фильтры:     {report.Input.ActiveMouseCount} / [{string.Join(", ", report.Input.MouseUpperFilters)}]");
        Console.WriteLine($"  Драйверы / без ЭЦП: {report.Drivers.Count} / {unsignedDrivers}");
        Console.WriteLine($"  Процессы (уник.):   {report.Processes.Count}");
        Console.WriteLine($"  BAM / ShimCache:    {report.Traces.BamRecent.Count} / {report.Traces.ShimCache?.Count ?? 0} (Prefetch: {report.Traces.PrefetchCount?.ToString() ?? "недоступно"})");
        Console.WriteLine($"  Очистки журналов:   {report.Traces.EventLogCleared.Count}");
    }

    private static async Task<(bool Ok, string Message)> SubmitReportAsync(
        string endpoint,
        string code,
        PcCheckReport report)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("WfarenaChecker", PcCheckRunner.CheckerVersion));

        var payload = new PcCheckSubmitRequest(code, report);
        var json = JsonSerializer.Serialize(payload, PcCheckJsonContext.Default.PcCheckSubmitRequest);
        using var content = new StringContent(json, new UTF8Encoding(false), "application/json");

        HttpResponseMessage response;
        try
        {
            response = await http.PostAsync(endpoint, content);
        }
        catch (HttpRequestException ex)
        {
            return (false, $"Не удалось подключиться к серверу WFARENA ({ex.Message}). Проверьте интернет.");
        }
        catch (TaskCanceledException)
        {
            return (false, "Превышено время ожидания ответа от сервера WFARENA (30 сек.).");
        }

        var body = await response.Content.ReadAsStringAsync();
        if (response.IsSuccessStatusCode)
        {
            try
            {
                using var doc = JsonDocument.Parse(body);
                var checkId = doc.RootElement.TryGetProperty("checkId", out var idEl) ? idEl.GetString() : null;
                return (true, string.IsNullOrEmpty(checkId)
                    ? "Отчёт успешно принят сервером WFARENA."
                    : $"Отчёт успешно принят сервером WFARENA (ID: {checkId}).");
            }
            catch
            {
                return (true, "Отчёт успешно принят сервером WFARENA.");
            }
        }

        var serverError = TryExtractErrorMessage(body);
        return (false, serverError ?? $"Сервер вернул код {(int)response.StatusCode}.");
    }

    private static string? TryExtractErrorMessage(string body)
    {
        if (string.IsNullOrWhiteSpace(body)) return null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.TryGetProperty("error", out var err) && err.ValueKind == JsonValueKind.Object &&
                err.TryGetProperty("message", out var nestedMsg))
            {
                return nestedMsg.GetString();
            }
            if (root.TryGetProperty("message", out var msg))
                return msg.ValueKind == JsonValueKind.String ? msg.GetString() : msg.GetRawText();
        }
        catch
        {
            // Ignore non-JSON error body.
        }
        return null;
    }

    private static void PauseIfInteractive(bool interactive)
    {
        if (!interactive) return;
        Console.WriteLine();
        Console.Write("Нажмите Enter для закрытия окна...");
        Console.ReadLine();
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Использование: wfarena-checker.exe [опции]");
        Console.WriteLine("  --code WF-XXXX-XXXX   Передать одноразовый код без интерактивного ввода");
        Console.WriteLine("  --api https://...     Адрес сервера WFARENA (по умолчанию https://wfarena.ru)");
        Console.WriteLine("  --dry-run             Выполнить проверку локально без отправки на сервер");
        Console.WriteLine("  --out report.json     Сохранить собранный отчёт в JSON-файл");
        Console.WriteLine("  --yes                 Подтвердить согласие без интерактивного запроса");
        Console.WriteLine("  --allow-running-game  Не блокировать запуск, если открыт Warface (только тест)");
        Console.WriteLine("  --help                Показать справку");
    }

    private sealed record CliOptions(
        string? Code,
        string ApiBase,
        bool DryRun,
        string? OutPath,
        bool AutoConsent,
        bool AllowRunningGame,
        bool ShowHelp);

    private static CliOptions ParseArgs(string[] args)
    {
        string? code = null;
        string apiBase = DefaultApiBase;
        var dryRun = false;
        string? outPath = null;
        var autoConsent = false;
        var allowRunningGame = false;
        var showHelp = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i].ToLowerInvariant())
            {
                case "--code" when i + 1 < args.Length:
                    code = args[++i].Trim().ToUpperInvariant();
                    break;
                case "--api" when i + 1 < args.Length:
                    apiBase = args[++i].Trim();
                    break;
                case "--out" when i + 1 < args.Length:
                    outPath = args[++i].Trim();
                    break;
                case "--dry-run":
                    dryRun = true;
                    break;
                case "--yes" or "-y":
                    autoConsent = true;
                    break;
                case "--allow-running-game":
                    allowRunningGame = true;
                    break;
                case "--help" or "-h" or "/?":
                    showHelp = true;
                    break;
            }
        }

        return new CliOptions(code, apiBase, dryRun, outPath, autoConsent, allowRunningGame, showHelp);
    }
}
