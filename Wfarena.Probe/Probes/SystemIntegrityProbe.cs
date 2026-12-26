using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using Wfarena.Probe.Models;

namespace Wfarena.Probe.Probes;

/// <summary>Reads OS version, uptime, Secure Boot, Test Signing, Kernel Debug, HVCI and Defender state (read-only).</summary>
public static partial class SystemIntegrityProbe
{
    private const int SystemCodeIntegrityInformation = 0x67;
    private const int SystemDmaGuardPolicyInformation = 0xCA;
    private const uint CodeIntegrityOptionTestSign = 0x00000002;
    private const uint CodeIntegrityOptionDebugMode = 0x00000080;

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemCodeIntegrityInfo
    {
        public uint Length;
        public uint CodeIntegrityOptions;
    }

    [LibraryImport("ntdll.dll")]
    private static partial int NtQuerySystemInformation(
        int systemInformationClass,
        ref SystemCodeIntegrityInfo systemInformation,
        int systemInformationLength,
        out int returnLength);

    [LibraryImport("ntdll.dll", EntryPoint = "NtQuerySystemInformation")]
    private static partial int NtQueryDmaGuard(
        int systemInformationClass,
        out byte dmaGuardPolicyEnabled,
        int systemInformationLength,
        out int returnLength);

    public static bool IsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static SystemIntegrityInfo Collect(bool warfaceRunning)
    {
        var (caption, build) = ReadOsVersion();
        var uptimeMinutes = (int)Math.Clamp(Environment.TickCount64 / 60_000L, 0, 5_000_000);
        var (testSigning, kernelDebug) = ReadCodeIntegrity();
        var secureBoot = ReadDwordBool(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
        var hvci = ReadDwordBool(
            @"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled");
        var dmaProtection = ReadKernelDmaProtection();
        var defenderDisabled = ReadDwordBool(
            @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring");
        bool? defenderEnabled = defenderDisabled.HasValue ? !defenderDisabled.Value : null;

        return new SystemIntegrityInfo(
            OsCaption: caption,
            OsBuild: build,
            UptimeMinutes: uptimeMinutes,
            SecureBoot: secureBoot,
            TestSigning: testSigning,
            KernelDebug: kernelDebug,
            HvciEnabled: hvci,
            KernelDmaProtection: dmaProtection,
            DefenderEnabled: defenderEnabled,
            WarfaceRunning: warfaceRunning
        );
    }

    private static (string Caption, string Build) ReadOsVersion()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            var name = key?.GetValue("ProductName")?.ToString() ?? "Windows";
            var build = key?.GetValue("CurrentBuildNumber")?.ToString() ?? Environment.OSVersion.Version.Build.ToString();
            var ubr = key?.GetValue("UBR")?.ToString();
            if (int.TryParse(build, out var b) && b >= 22000 && name.Contains("Windows 10", StringComparison.OrdinalIgnoreCase))
            {
                name = name.Replace("Windows 10", "Windows 11", StringComparison.OrdinalIgnoreCase);
            }
            var fullBuild = string.IsNullOrEmpty(ubr) ? build : $"{build}.{ubr}";
            return (name.Trim(), fullBuild);
        }
        catch
        {
            return ("Windows", Environment.OSVersion.Version.ToString());
        }
    }

    private static (bool TestSigning, bool KernelDebug) ReadCodeIntegrity()
    {
        var testSigning = false;
        var kernelDebug = false;
        try
        {
            var info = new SystemCodeIntegrityInfo { Length = (uint)Marshal.SizeOf<SystemCodeIntegrityInfo>() };
            if (NtQuerySystemInformation(SystemCodeIntegrityInformation, ref info, (int)info.Length, out _) == 0)
            {
                testSigning = (info.CodeIntegrityOptions & CodeIntegrityOptionTestSign) != 0;
                kernelDebug = (info.CodeIntegrityOptions & CodeIntegrityOptionDebugMode) != 0;
            }
        }
        catch
        {
            // Fallback to SystemStartOptions below.
        }

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control");
            var opts = key?.GetValue("SystemStartOptions")?.ToString() ?? string.Empty;
            if (opts.Contains("TESTSIGNING", StringComparison.OrdinalIgnoreCase)) testSigning = true;
            if (opts.Contains("DEBUG", StringComparison.OrdinalIgnoreCase) &&
                !opts.Contains("NODEBUG", StringComparison.OrdinalIgnoreCase)) kernelDebug = true;
        }
        catch
        {
            // Ignore.
        }
        return (testSigning, kernelDebug);
    }

    private static bool? ReadKernelDmaProtection()
    {
        try
        {
            return NtQueryDmaGuard(SystemDmaGuardPolicyInformation, out var enabled, sizeof(byte), out _) == 0
                ? enabled != 0
                : null;
        }
        catch
        {
            return null;
        }
    }

    private static bool? ReadDwordBool(string subKey, string name)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKey);
            var val = key?.GetValue(name);
            return val is int i ? i != 0 : null;
        }
        catch
        {
            return null;
        }
    }
}
