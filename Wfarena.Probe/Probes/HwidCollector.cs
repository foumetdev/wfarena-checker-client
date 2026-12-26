using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace Wfarena.Probe.Probes;

/// <summary>
/// Builds a deterministic, irreversible SHA-256 hardware fingerprint purely from read-only registry hardware keys
/// (no WMI dependency, no raw serials leave the device).
/// </summary>
public static class HwidCollector
{
    public static string ComputeHash()
    {
        var parts = new List<string>();
        AddReg(parts, @"SOFTWARE\Microsoft\Cryptography", "MachineGuid");
        AddReg(parts, @"SYSTEM\HardwareConfig", "LastConfig");
        AddReg(parts, @"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardManufacturer");
        AddReg(parts, @"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardProduct");
        AddReg(parts, @"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer");
        AddReg(parts, @"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName");
        AddReg(parts, @"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVendor");
        AddReg(parts, @"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString");
        AddReg(parts, @"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "Identifier");

        // Storage controller device instance IDs (stable across OS reinstalls, read-only).
        foreach (var bus in new[] { @"SYSTEM\CurrentControlSet\Enum\SCSI", @"SYSTEM\CurrentControlSet\Enum\NVME" })
        {
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(bus);
                if (root is null) continue;
                var ids = new List<string>();
                foreach (var model in root.GetSubKeyNames().OrderBy(x => x, StringComparer.OrdinalIgnoreCase).Take(6))
                {
                    using var mKey = root.OpenSubKey(model);
                    if (mKey is null) continue;
                    foreach (var inst in mKey.GetSubKeyNames().OrderBy(x => x, StringComparer.OrdinalIgnoreCase).Take(4))
                    {
                        ids.Add($"{model}/{inst}");
                    }
                }
                if (ids.Count > 0) parts.Add($"{bus}={string.Join(',', ids)}");
            }
            catch
            {
                // Non-fatal: continue collecting remaining hardware signals.
            }
        }

        var canonical = "wfarena-hwid-v1|" + string.Join('|', parts);
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexStringLower(digest);
    }

    private static void AddReg(List<string> parts, string subKey, string valueName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKey);
            var val = key?.GetValue(valueName)?.ToString()?.Trim();
            if (!string.IsNullOrEmpty(val)) parts.Add($"{valueName}={val}");
        }
        catch
        {
            // Ignore unreadable keys.
        }
    }
}
