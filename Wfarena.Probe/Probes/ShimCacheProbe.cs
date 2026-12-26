using System.Text;
using Microsoft.Win32;
using Wfarena.Probe.Models;

namespace Wfarena.Probe.Probes;

/// <summary>
/// Read-only parser for Windows 10/11 AppCompatCache (ShimCache, "10ts" signature).
/// Records executable paths seen by the OS even when SysMain/Prefetch is disabled or BAM has rolled over.
/// Every path is masked via PathMasker before leaving the PC (152-ФЗ).
/// </summary>
public static class ShimCacheProbe
{
    private const string RegistryPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache";
    private const uint Win10Signature = 0x73743031; // ASCII "10ts" in little-endian

    public static IReadOnlyList<ShimCacheEntryInfo> Collect(int maxCount = 150)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(RegistryPath);
            if (key?.GetValue("AppCompatCache") is not byte[] data || data.Length < 64)
                return Array.Empty<ShimCacheEntryInfo>();

            return ParseWin10Buffer(data, maxCount);
        }
        catch
        {
            // Registry key may require elevated permissions on hardened systems.
            return Array.Empty<ShimCacheEntryInfo>();
        }
    }

    internal static IReadOnlyList<ShimCacheEntryInfo> ParseWin10Buffer(byte[] data, int maxCount = 150)
    {
        var pos = FindFirstRecordOffset(data);
        if (pos < 0) return Array.Empty<ShimCacheEntryInfo>();

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var suspect = new List<ShimCacheEntryInfo>();
        var regular = new List<ShimCacheEntryInfo>();
        var guard = 0;

        while (pos + 14 <= data.Length && guard++ < 4096)
        {
            if (BitConverter.ToUInt32(data, pos) != Win10Signature) break;

            var dataSize = BitConverter.ToUInt32(data, pos + 8);
            var nextPos = pos + 12L + dataSize;
            if (dataSize < 10 || nextPos > data.Length || nextPos <= pos) break;

            var pathByteLen = BitConverter.ToUInt16(data, pos + 12);
            var pathStart = pos + 14;
            if (pathByteLen >= 4 && pathByteLen <= 2048 && (pathByteLen & 1) == 0 && pathStart + pathByteLen <= nextPos)
            {
                var rawPath = Encoding.Unicode.GetString(data, pathStart, pathByteLen).TrimEnd('\0');
                if (IsRelevantBinary(rawPath))
                {
                    var sanitized = PathMasker.Sanitize(rawPath, 250);
                    if (!string.IsNullOrEmpty(sanitized) && seen.Add(sanitized))
                    {
                        string? modifiedAt = null;
                        var timeStart = pathStart + pathByteLen;
                        if (timeStart + 8 <= nextPos)
                        {
                            var ft = BitConverter.ToInt64(data, timeStart);
                            if (ft > 0 && ft < 2_650_467_743_999_999_999L)
                            {
                                var dt = DateTime.FromFileTimeUtc(ft);
                                if (dt.Year is >= 2000 and <= 2050) modifiedAt = dt.ToString("O");
                            }
                        }

                        var entry = new ShimCacheEntryInfo(sanitized, modifiedAt);
                        if (ExecutionTracesProbe.IsSuspiciousTool(sanitized))
                            suspect.Add(entry);
                        else if (regular.Count < maxCount)
                            regular.Add(entry);
                    }
                }
            }

            pos = (int)nextPos;
        }

        if (suspect.Count == 0) return regular;
        var merged = new List<ShimCacheEntryInfo>(Math.Min(maxCount, suspect.Count + regular.Count));
        foreach (var item in suspect)
        {
            if (merged.Count >= maxCount) break;
            merged.Add(item);
        }
        foreach (var item in regular)
        {
            if (merged.Count >= maxCount) break;
            merged.Add(item);
        }
        return merged;
    }

    private static int FindFirstRecordOffset(byte[] data)
    {
        if (data.Length < 64) return -1;
        var headerOffset = BitConverter.ToInt32(data, 0);
        if (headerOffset >= 32 && headerOffset + 14 <= data.Length &&
            BitConverter.ToUInt32(data, headerOffset) == Win10Signature)
        {
            return headerOffset;
        }

        var limit = Math.Min(data.Length - 14, 256);
        for (var i = 32; i <= limit; i += 4)
        {
            if (BitConverter.ToUInt32(data, i) == Win10Signature) return i;
        }
        return -1;
    }

    private static bool IsRelevantBinary(string path) =>
        path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith(".sys", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase);
}
