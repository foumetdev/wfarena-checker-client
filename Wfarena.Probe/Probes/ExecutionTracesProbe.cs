using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Wfarena.Probe.Models;

namespace Wfarena.Probe.Probes;

/// <summary>
/// Read-only execution traces: BAM/DAM registry timestamps, Prefetch metadata, USBSTOR history,
/// and Windows Event Log clear events (Security #1102, System #104).
/// </summary>
public static partial class ExecutionTracesProbe
{
    private const long ThirtyDaysMs = 30L * 24 * 60 * 60 * 1000;

    [GeneratedRegex(
        @"(cheat[\s_-]?engine|x64dbg|x32dbg|process[\s_-]?hacker|system[\s_-]?informer|extreme[\s_-]?injector|xenos|kdmapper|pcileech|kmbox|interception|rewasd|autohotkey|ahk2exe|bloody\d|macro[\s_-]?gamer|aimbot|wallhack|esp[\s_-]?loader)",
        RegexOptions.IgnoreCase)]
    private static partial Regex SuspiciousToolRegex();

    internal static bool IsSuspiciousTool(string text) => SuspiciousToolRegex().IsMatch(text);

    public static ExecutionTracesInfo Collect()
    {
        var bam = CollectBamEntries(120);
        var (pfCount, pfNewest, pfOldest, pfSuspect) = CollectPrefetch(80);
        var usbHistory = CollectUsbHistory(80);
        var logClears = CollectEventLogClears(40);
        var shimCache = ShimCacheProbe.Collect(150);

        return new ExecutionTracesInfo(
            BamRecent: bam,
            PrefetchCount: pfCount,
            PrefetchNewestAt: pfNewest,
            PrefetchOldestAt: pfOldest,
            PrefetchSuspicious: pfSuspect,
            UsbHistory: usbHistory,
            EventLogCleared: logClears,
            ShimCache: shimCache
        );
    }

    private static IReadOnlyList<BamEntryInfo> CollectBamEntries(int maxCount)
    {
        var latestByPath = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        var rootPaths = new[]
        {
            @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
            @"SYSTEM\CurrentControlSet\Services\bam\UserSettings",
            @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings",
        };

        foreach (var rootPath in rootPaths)
        {
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(rootPath);
                if (root is null) continue;

                foreach (var sidName in root.GetSubKeyNames())
                {
                    try
                    {
                        using var sidKey = root.OpenSubKey(sidName);
                        if (sidKey is null) continue;

                        foreach (var valueName in sidKey.GetValueNames())
                        {
                            if (string.IsNullOrWhiteSpace(valueName) ||
                                valueName.Equals("Version", StringComparison.OrdinalIgnoreCase) ||
                                valueName.Equals("SequenceNumber", StringComparison.OrdinalIgnoreCase))
                            {
                                continue;
                            }

                            if (sidKey.GetValue(valueName) is not byte[] bytes || bytes.Length < 8) continue;
                            var fileTime = BitConverter.ToInt64(bytes, 0);
                            if (fileTime <= 0 || fileTime >= 2_650_467_743_999_999_999L) continue;

                            var executedAt = DateTime.FromFileTimeUtc(fileTime);
                            if (executedAt.Year < 2015 || executedAt.Year > 2050) continue;

                            var sanitized = PathMasker.Sanitize(valueName, 250);
                            if (string.IsNullOrEmpty(sanitized)) continue;

                            if (!latestByPath.TryGetValue(sanitized, out var prev) || executedAt > prev)
                                latestByPath[sanitized] = executedAt;
                        }
                    }
                    catch
                    {
                        // Individual SID key unreadable without elevation.
                    }
                }
            }
            catch
            {
                // Root key missing or unreadable.
            }
        }

        return latestByPath
            .OrderByDescending(kv => kv.Value)
            .Take(maxCount)
            .Select(kv => new BamEntryInfo(kv.Key, kv.Value.ToString("O")))
            .ToList();
    }

    private static (int? Count, string? Newest, string? Oldest, IReadOnlyList<string> Suspicious) CollectPrefetch(int maxSuspicious)
    {
        try
        {
            var pfDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
            if (!Directory.Exists(pfDir)) return (null, null, null, Array.Empty<string>());

            var dirInfo = new DirectoryInfo(pfDir);
            var count = 0;
            DateTime? newest = null;
            DateTime? oldest = null;
            var suspicious = new List<string>();

            foreach (var file in dirInfo.EnumerateFiles("*.pf"))
            {
                count++;
                var wt = file.LastWriteTimeUtc;
                if (newest is null || wt > newest) newest = wt;
                if (oldest is null || wt < oldest) oldest = wt;

                if (suspicious.Count < maxSuspicious && SuspiciousToolRegex().IsMatch(file.Name))
                {
                    var name = file.Name.Length > 250 ? file.Name[..250] : file.Name;
                    suspicious.Add(name);
                }
            }

            return (count, newest?.ToString("O"), oldest?.ToString("O"), suspicious);
        }
        catch
        {
            // Prefetch folder requires elevation on default Windows ACLs.
            return (null, null, null, Array.Empty<string>());
        }
    }

    private static IReadOnlyList<UsbHistoryEntry> CollectUsbHistory(int maxCount)
    {
        var byLabel = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR");
            if (root is null) return Array.Empty<UsbHistoryEntry>();

            foreach (var deviceClass in root.GetSubKeyNames())
            {
                string? friendly = null;
                string? latestSeen = null;
                try
                {
                    using var classKey = root.OpenSubKey(deviceClass);
                    if (classKey is not null)
                    {
                        foreach (var instance in classKey.GetSubKeyNames())
                        {
                            using var instKey = classKey.OpenSubKey(instance);
                            var candidate = instKey?.GetValue("FriendlyName") as string;
                            if (friendly is null && !string.IsNullOrWhiteSpace(candidate))
                                friendly = candidate.Trim();

                            var seenAt = HardwareDeviceProbe.TryGetDeviceLastSeen($@"USBSTOR\{deviceClass}\{instance}");
                            if (seenAt is not null && (latestSeen is null || string.CompareOrdinal(seenAt, latestSeen) > 0))
                                latestSeen = seenAt;
                        }
                    }
                }
                catch
                {
                    // Fall back to subkey name.
                }

                var label = string.IsNullOrWhiteSpace(friendly) ? deviceClass : friendly;
                if (label.Length > 250) label = label[..250];
                if (!byLabel.TryGetValue(label, out var prev) ||
                    (latestSeen is not null && (prev is null || string.CompareOrdinal(latestSeen, prev) > 0)))
                {
                    byLabel[label] = latestSeen;
                }
            }
        }
        catch
        {
            // Ignore registry access failures.
        }

        return byLabel
            .OrderByDescending(kv => kv.Value ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Take(maxCount)
            .Select(kv => new UsbHistoryEntry(kv.Key, kv.Value))
            .ToList();
    }

    private static IReadOnlyList<EventLogClearInfo> CollectEventLogClears(int maxCount)
    {
        var results = new List<EventLogClearInfo>();
        QueryClears("Security", 1102, results, maxCount);
        QueryClears("System", 104, results, maxCount);
        return results
            .OrderByDescending(e => e.At, StringComparer.Ordinal)
            .Take(maxCount)
            .ToList();
    }

    private static void QueryClears(string logName, int eventId, List<EventLogClearInfo> output, int maxCount)
    {
        try
        {
            var xpath = $"*[System[(EventID={eventId}) and TimeCreated[timediff(@SystemTime) <= {ThirtyDaysMs}]]]";
            var query = new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);

            while (output.Count < maxCount)
            {
                using var record = reader.ReadEvent();
                if (record is null) break;
                var at = (record.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow).ToString("O");
                output.Add(new EventLogClearInfo(logName, eventId, at));
            }
        }
        catch
        {
            // Security log requires Administrator privileges; System log usually succeeds without.
        }
    }
}
