using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Wfarena.Probe.Models;

namespace Wfarena.Probe.Probes;

/// <summary>
/// Read-only enumeration of loaded kernel drivers and running user-mode processes.
/// Combines EnumDeviceDrivers (full kernel image list when elevated) with active SCM SERVICE_DRIVER
/// entries (works even on Windows 11 24H2+ without elevation).
/// Never opens a handle to Warface or MRAC processes (GameGuard).
/// </summary>
public static class DriverProcessProbe
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    private const uint SC_ENUM_PROCESS_INFO = 0;
    private const uint SERVICE_DRIVER = 0x0000000B;
    private const uint SERVICE_ACTIVE = 0x00000001;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ENUM_SERVICE_STATUS_PROCESS
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    [DllImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumDeviceDrivers(
        [Out] IntPtr[]? lpImageBase,
        uint cb,
        out uint lpcbNeeded);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetDeviceDriverFileNameW(
        IntPtr imageBase,
        [Out] char[] lpFilename,
        uint nSize);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(
        string? lpMachineName,
        string? lpDatabaseName,
        uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumServicesStatusExW(
        IntPtr hSCManager,
        uint infoLevel,
        uint dwServiceType,
        uint dwServiceState,
        IntPtr lpServices,
        uint cbBufSize,
        out uint pcbBytesNeeded,
        out uint lpServicesReturned,
        ref uint lpResumeHandle,
        string? pszGroupName);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static (IReadOnlyList<DriverInfo> Drivers, IReadOnlyList<ProcessInfo> Processes) Collect(
        int maxDrivers = 400,
        int maxProcesses = 400)
    {
        var sigCache = new Dictionary<string, SignatureResult>(StringComparer.OrdinalIgnoreCase);
        var drivers = CollectDrivers(sigCache, maxDrivers);
        var processes = CollectProcesses(sigCache, maxProcesses);
        return (drivers, processes);
    }

    private static IReadOnlyList<DriverInfo> CollectDrivers(
        Dictionary<string, SignatureResult> sigCache,
        int maxCount)
    {
        var list = new List<DriverInfo>();
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
        var sysDrive = Path.GetPathRoot(winDir)?.TrimEnd('\\') ?? "C:";
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddDriverPath(string rawPath)
        {
            var diskPath = ResolveDriverDiskPath(rawPath, winDir, sysDrive);
            var sanitized = PathMasker.Sanitize(diskPath, 250);
            if (string.IsNullOrEmpty(sanitized) || !seen.Add(sanitized)) return;

            var name = Clamp(Path.GetFileName(diskPath), 250);
            if (string.IsNullOrEmpty(name)) name = sanitized;

            var sig = VerifyCached(diskPath, sigCache);
            // Hash non-Microsoft AND WHQL third-party drivers ("Hardware Compatibility Publisher") so BYOVD hashes are always captured.
            var isCoreMicrosoft = sig.Signed == true &&
                sig.Signer is not null &&
                sig.Signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) &&
                !sig.Signer.Contains("Hardware Compatibility", StringComparison.OrdinalIgnoreCase);

            var sha = !isCoreMicrosoft && File.Exists(diskPath)
                ? AuthenticodeVerifier.ComputeSha256(diskPath)
                : null;

            list.Add(new DriverInfo(name, sanitized, sig.Signed, sig.Signer, sha));
        }

        // Source 1: EnumDeviceDrivers (all loaded kernel modules when elevated).
        if (EnumDeviceDrivers(null, 0, out var needed) && needed > 0)
        {
            var count = (int)(needed / (uint)IntPtr.Size) + 32;
            var bases = new IntPtr[count];
            if (EnumDeviceDrivers(bases, (uint)(bases.Length * IntPtr.Size), out needed))
            {
                var actualCount = Math.Min(bases.Length, (int)(needed / (uint)IntPtr.Size));
                var buf = new char[1024];
                for (var i = 0; i < actualCount; i++)
                {
                    if (bases[i] == IntPtr.Zero) continue;
                    var len = GetDeviceDriverFileNameW(bases[i], buf, (uint)buf.Length);
                    if (len > 0) AddDriverPath(new string(buf, 0, (int)len));
                }
            }
        }

        // Source 2: Active kernel/filesystem driver services via SCM (works even without elevation on Win11 24H2+).
        foreach (var rawPath in EnumerateActiveDriverServicePaths(winDir))
        {
            AddDriverPath(rawPath);
        }

        return list
            .OrderBy(d => PriorityRank(d.Signed, d.Signer))
            .ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
            .Take(maxCount)
            .ToList();
    }

    private static IEnumerable<string> EnumerateActiveDriverServicePaths(string winDir)
    {
        var results = new List<string>();
        var scm = OpenSCManagerW(null, null, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero) return results;

        IntPtr buffer = IntPtr.Zero;
        try
        {
            uint resume = 0;
            EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                IntPtr.Zero, 0, out var bytesNeeded, out _, ref resume, null);
            if (bytesNeeded == 0 || bytesNeeded > 8 * 1024 * 1024) return results;

            buffer = Marshal.AllocHGlobal((int)bytesNeeded);
            resume = 0;
            if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                buffer, bytesNeeded, out _, out var returned, ref resume, null))
            {
                return results;
            }

            var stride = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESS>();
            for (var i = 0; i < returned; i++)
            {
                var entry = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESS>(IntPtr.Add(buffer, i * stride));
                var svcName = Marshal.PtrToStringUni(entry.lpServiceName);
                if (string.IsNullOrWhiteSpace(svcName)) continue;

                string? imgPath = null;
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{svcName}");
                    imgPath = key?.GetValue("ImagePath")?.ToString();
                }
                catch
                {
                    // Ignore unreadable service key.
                }

                if (string.IsNullOrWhiteSpace(imgPath))
                    imgPath = Path.Combine(winDir, "System32", "drivers", svcName + ".sys");
                results.Add(imgPath);
            }
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            CloseServiceHandle(scm);
        }

        return results;
    }

    private static IReadOnlyList<ProcessInfo> CollectProcesses(
        Dictionary<string, SignatureResult> sigCache,
        int maxCount)
    {
        var list = new List<ProcessInfo>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var buf = new char[1024];

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var rawName = proc.ProcessName;
                if (string.IsNullOrWhiteSpace(rawName)) continue;
                var displayName = Clamp(rawName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? rawName : rawName + ".exe", 250);

                // Strict safety rule: never open any handle to Warface or MRAC processes.
                if (GameGuard.IsProtectedProcessName(rawName))
                {
                    if (seen.Add(displayName + "|"))
                        list.Add(new ProcessInfo(displayName, null, null, null));
                    continue;
                }

                var diskPath = TryQueryProcessPath(proc.Id, buf);
                var sanitized = diskPath is not null ? PathMasker.Sanitize(diskPath, 250) : null;
                if (!seen.Add($"{displayName}|{sanitized ?? ""}")) continue;

                var sig = diskPath is not null ? VerifyCached(diskPath, sigCache) : new SignatureResult(null, null);
                list.Add(new ProcessInfo(displayName, sanitized, sig.Signed, sig.Signer));
            }
            catch
            {
                // Process exited between enumeration and inspection — ignore.
            }
            finally
            {
                proc.Dispose();
            }
        }

        return list
            .OrderBy(p => PriorityRank(p.Signed, p.Signer))
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .Take(maxCount)
            .ToList();
    }

    private static string? TryQueryProcessPath(int pid, char[] buf)
    {
        if (pid <= 4) return null;
        var hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero) return null;
        try
        {
            var size = (uint)buf.Length;
            return QueryFullProcessImageNameW(hProc, 0, buf, ref size) && size > 0
                ? new string(buf, 0, (int)size)
                : null;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    private static string ResolveDriverDiskPath(string rawPath, string winDir, string sysDrive)
    {
        var s = rawPath.Trim();
        if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            return winDir + s[@"\SystemRoot".Length..];
        if (s.StartsWith(@"\??\", StringComparison.Ordinal))
            return s[4..];
        if (s.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase))
            return sysDrive + s;
        if (!s.Contains(':') && s.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
            return Path.Combine(winDir, s);
        return s;
    }

    private static SignatureResult VerifyCached(string diskPath, Dictionary<string, SignatureResult> cache)
    {
        if (cache.TryGetValue(diskPath, out var existing)) return existing;
        var result = AuthenticodeVerifier.VerifyFile(diskPath);
        cache[diskPath] = result;
        return result;
    }

    private static int PriorityRank(bool? signed, string? signer)
    {
        if (signed == false) return 0;
        if (signed == true && (signer is null || !signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))) return 1;
        if (signed is null) return 2;
        return 3;
    }

    private static string Clamp(string s, int max) => s.Length > max ? s[..max] : s;
}
