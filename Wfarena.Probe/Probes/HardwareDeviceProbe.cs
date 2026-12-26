using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Wfarena.Probe.Models;

namespace Wfarena.Probe.Probes;

/// <summary>
/// Read-only hardware & input enumeration via Windows SetupAPI + CfgMgr32 + Registry Enum history
/// (zero WMI dependency; catches unplugged PCIe/USB devices and custom mouse/keyboard filters).
/// </summary>
public static partial class HardwareDeviceProbe
{
    private const uint DIGCF_PRESENT = 0x00000002;
    private const uint DIGCF_ALLCLASSES = 0x00000004;
    private const uint DIGCF_DEVICEINTERFACE = 0x00000010;

    private const uint SPDRP_DEVICEDESC = 0x00000000;
    private const uint SPDRP_SERVICE = 0x00000004;
    private const uint SPDRP_CLASS = 0x00000007;
    private const uint SPDRP_MFG = 0x0000000B;
    private const uint SPDRP_FRIENDLYNAME = 0x0000000C;

    private const uint DN_STARTED = 0x00000008;
    private const uint CM_LOCATE_DEVNODE_PHANTOM = 0x00000001;
    private const uint DEVPROP_TYPE_FILETIME = 0x00000010;
    private const long MIN_VALID_FILETIME = 116444736000000000L; // 1970-01-01T00:00:00Z

    private static readonly Guid GUID_DEVINTERFACE_MOUSE = new("378DE44C-56EF-11D1-BC8C-00A0C91405DD");
    private static readonly Guid DEVPKEY_DEVICE_DATES_GUID = new("83DA6326-97A6-4088-9453-A1923F573B29");
    private static readonly DEVPROPKEY DEVPKEY_Device_FirstInstallDate = new() { fmtid = DEVPKEY_DEVICE_DATES_GUID, pid = 101 };
    private static readonly DEVPROPKEY DEVPKEY_Device_LastArrivalDate = new() { fmtid = DEVPKEY_DEVICE_DATES_GUID, pid = 102 };
    private static readonly DEVPROPKEY DEVPKEY_Device_LastRemovalDate = new() { fmtid = DEVPKEY_DEVICE_DATES_GUID, pid = 103 };

    private static readonly HashSet<string> PriorityVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        "10EE", "1172", "1204", "0403", "1D50", "0666", "1337", "10DC",
        "2341", "1A86", "10C4", "0525",
    };

    [GeneratedRegex(@"VEN_([0-9A-F]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex PciVendorRegex();

    [GeneratedRegex(@"DEV_([0-9A-F]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex PciDeviceRegex();

    [GeneratedRegex(@"SUBSYS_([0-9A-F]{8})", RegexOptions.IgnoreCase)]
    private static partial Regex PciSubsysRegex();

    [GeneratedRegex(@"VID_([0-9A-F]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex UsbVendorRegex();

    [GeneratedRegex(@"PID_([0-9A-F]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex UsbProductRegex();

    [GeneratedRegex(@"\b(pcileech|screamer|capdma|raptordma|enigma|kmbox|makcu|squirrel|ft60[01]|fpga|arduino|ch34[013]|cp210|cronus|xim|titan)\b", RegexOptions.IgnoreCase)]
    private static partial Regex PriorityNameRegex();

    [StructLayout(LayoutKind.Sequential)]
    private struct DEVPROPKEY
    {
        public Guid fmtid;
        public uint pid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SetupDiGetClassDevsW(
        IntPtr classGuid,
        string? enumerator,
        IntPtr hwndParent,
        uint flags);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SetupDiGetClassDevsW(
        ref Guid classGuid,
        string? enumerator,
        IntPtr hwndParent,
        uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiEnumDeviceInfo(
        IntPtr deviceInfoSet,
        uint memberIndex,
        ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceInstanceIdW(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        char[]? deviceInstanceId,
        uint deviceInstanceIdSize,
        out uint requiredSize);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceRegistryPropertyW(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        uint property,
        out uint propertyRegDataType,
        byte[]? propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize);

    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Get_DevNode_Status(
        out uint status,
        out uint problemNumber,
        uint devInst,
        uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Locate_DevNodeW(
        out uint devInst,
        string deviceId,
        uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_DevNode_PropertyW(
        uint devInst,
        ref DEVPROPKEY propertyKey,
        out uint propertyType,
        byte[]? propertyBuffer,
        ref uint propertyBufferSize,
        uint flags);

    public static IReadOnlyList<PcieDeviceInfo> CollectPcie(int maxCount = 250)
    {
        var list = new List<PcieDeviceInfo>();
        var hDevInfo = SetupDiGetClassDevsW(IntPtr.Zero, "PCI", IntPtr.Zero, DIGCF_PRESENT | DIGCF_ALLCLASSES);
        if (hDevInfo == IntPtr.Zero || hDevInfo == new IntPtr(-1)) return list;

        try
        {
            var devData = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
            for (uint idx = 0; SetupDiEnumDeviceInfo(hDevInfo, idx, ref devData); idx++)
            {
                var pnpId = Clamp(GetInstanceId(hDevInfo, ref devData), 250);
                if (string.IsNullOrEmpty(pnpId)) continue;

                var friendly = GetStringProperty(hDevInfo, ref devData, SPDRP_FRIENDLYNAME);
                var desc = GetStringProperty(hDevInfo, ref devData, SPDRP_DEVICEDESC);
                var name = Clamp(string.IsNullOrWhiteSpace(friendly) ? (desc ?? pnpId) : friendly, 250);
                var mfg = ClampNullable(GetStringProperty(hDevInfo, ref devData, SPDRP_MFG), 250);
                var devClass = ClampNullable(GetStringProperty(hDevInfo, ref devData, SPDRP_CLASS), 64);

                var ven = MatchGroup(PciVendorRegex(), pnpId);
                var dev = MatchGroup(PciDeviceRegex(), pnpId);
                var subsys = MatchGroup(PciSubsysRegex(), pnpId);

                var problemCode = 0;
                var statusText = "Unknown";
                if (CM_Get_DevNode_Status(out var statusBits, out var prob, devData.DevInst, 0) == 0)
                {
                    problemCode = (int)Math.Min(prob, 1000u);
                    statusText = problemCode > 0
                        ? "Problem"
                        : (statusBits & DN_STARTED) != 0 ? "OK" : "Stopped";
                }

                var firstInstall = ReadDeviceTimestamp(devData.DevInst, DEVPKEY_Device_FirstInstallDate);
                var lastArrival = ReadDeviceTimestamp(devData.DevInst, DEVPKEY_Device_LastArrivalDate);
                list.Add(new PcieDeviceInfo(name, pnpId, ven, dev, subsys, devClass, statusText, problemCode, mfg, firstInstall, lastArrival));
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(hDevInfo);
        }

        return list
            .OrderByDescending(d => d.ProblemCode > 0 ? 1 : 0)
            .ThenBy(d => d.PnpId, StringComparer.OrdinalIgnoreCase)
            .Take(maxCount)
            .ToList();
    }

    public static IReadOnlyList<UsbHidDeviceInfo> CollectUsbAndHid(int maxCount = 250)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<UsbHidDeviceInfo>();

        foreach (var enumerator in new[] { "USB", "HID", "FTDIBUS" })
        {
            var hDevInfo = SetupDiGetClassDevsW(IntPtr.Zero, enumerator, IntPtr.Zero, DIGCF_PRESENT | DIGCF_ALLCLASSES);
            if (hDevInfo == IntPtr.Zero || hDevInfo == new IntPtr(-1)) continue;

            try
            {
                var devData = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
                for (uint idx = 0; SetupDiEnumDeviceInfo(hDevInfo, idx, ref devData); idx++)
                {
                    var pnpId = Clamp(GetInstanceId(hDevInfo, ref devData), 250);
                    if (string.IsNullOrEmpty(pnpId) || !seen.Add(pnpId)) continue;

                    var friendly = GetStringProperty(hDevInfo, ref devData, SPDRP_FRIENDLYNAME);
                    var desc = GetStringProperty(hDevInfo, ref devData, SPDRP_DEVICEDESC);
                    var name = Clamp(string.IsNullOrWhiteSpace(friendly) ? (desc ?? pnpId) : friendly, 250);
                    var service = ClampNullable(GetStringProperty(hDevInfo, ref devData, SPDRP_SERVICE), 60);

                    var vid = MatchGroup(UsbVendorRegex(), pnpId);
                    var pid = MatchGroup(UsbProductRegex(), pnpId);

                    var firstInstall = ReadDeviceTimestamp(devData.DevInst, DEVPKEY_Device_FirstInstallDate);
                    var lastArrival = ReadDeviceTimestamp(devData.DevInst, DEVPKEY_Device_LastArrivalDate);
                    list.Add(new UsbHidDeviceInfo(name, pnpId, vid, pid, service, firstInstall, lastArrival));
                }
            }
            finally
            {
                SetupDiDestroyDeviceInfoList(hDevInfo);
            }
        }

        return list
            .OrderBy(d => d.PnpId, StringComparer.OrdinalIgnoreCase)
            .Take(maxCount)
            .ToList();
    }

    /// <summary>
    /// Reads non-present (unplugged / phantom) PCIe and USB devices still recorded in HKLM\...\Enum\.
    /// Catches DMA cards or KMBox/Arduino adapters unplugged right before running the checker.
    /// </summary>
    public static IReadOnlyList<RemovedDeviceInfo> CollectRemovedDevices(
        IReadOnlyList<PcieDeviceInfo> presentPcie,
        IReadOnlyList<UsbHidDeviceInfo> presentUsb,
        int maxCount = 150)
    {
        var presentIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in presentPcie) presentIds.Add(d.PnpId);
        foreach (var d in presentUsb) presentIds.Add(d.PnpId);

        var removed = new List<RemovedDeviceInfo>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var bus in new[] { "PCI", "USB", "FTDIBUS" })
        {
            try
            {
                using var busKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{bus}");
                if (busKey is null) continue;

                foreach (var hwId in busKey.GetSubKeyNames())
                {
                    if (hwId.StartsWith("ROOT_HUB", StringComparison.OrdinalIgnoreCase)) continue;
                    using var hwKey = busKey.OpenSubKey(hwId);
                    if (hwKey is null) continue;

                    foreach (var instId in hwKey.GetSubKeyNames())
                    {
                        var pnpId = Clamp($@"{bus}\{hwId}\{instId}", 250);
                        if (presentIds.Contains(pnpId) || !seen.Add(pnpId)) continue;

                        using var instKey = hwKey.OpenSubKey(instId);
                        if (instKey is null) continue;

                        var friendly = CleanInfLabel(instKey.GetValue("FriendlyName") as string);
                        var desc = CleanInfLabel(instKey.GetValue("DeviceDesc") as string);
                        var name = Clamp(string.IsNullOrWhiteSpace(friendly) ? (desc ?? hwId) : friendly, 250);
                        var service = ClampNullable(instKey.GetValue("Service") as string, 60);

                        var vid = bus == "PCI" ? MatchGroup(PciVendorRegex(), pnpId) : MatchGroup(UsbVendorRegex(), pnpId);
                        var did = bus == "PCI" ? MatchGroup(PciDeviceRegex(), pnpId) : MatchGroup(UsbProductRegex(), pnpId);

                        string? firstInstall = null;
                        string? lastArrival = null;
                        string? lastRemoval = null;
                        if (CM_Locate_DevNodeW(out var phantomInst, pnpId, CM_LOCATE_DEVNODE_PHANTOM) == 0)
                        {
                            firstInstall = ReadDeviceTimestamp(phantomInst, DEVPKEY_Device_FirstInstallDate);
                            lastArrival = ReadDeviceTimestamp(phantomInst, DEVPKEY_Device_LastArrivalDate);
                            lastRemoval = ReadDeviceTimestamp(phantomInst, DEVPKEY_Device_LastRemovalDate);
                        }

                        removed.Add(new RemovedDeviceInfo(bus, name, pnpId, vid, did, service, firstInstall, lastArrival, lastRemoval));
                    }
                }
            }
            catch
            {
                // Non-fatal: continue scanning remaining buses.
            }
        }

        return removed
            .OrderByDescending(IsPriorityRemoved)
            .ThenBy(d => d.Bus == "PCI" ? 0 : 1)
            .ThenBy(d => d.PnpId, StringComparer.OrdinalIgnoreCase)
            .Take(maxCount)
            .ToList();
    }

    public static InputIntegrityInfo CollectInputIntegrity()
    {
        var mouseFilters = ReadUpperFilters(@"{4d36e96f-e325-11ce-bfc1-08002be10318}");
        var keyboardFilters = ReadUpperFilters(@"{4d36e96b-e325-11ce-bfc1-08002be10318}");
        var activeMice = CountActiveMice();
        return new InputIntegrityInfo(mouseFilters, keyboardFilters, activeMice);
    }

    private static IReadOnlyList<string> ReadUpperFilters(string classGuid)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Control\Class\{classGuid}");
            if (key?.GetValue("UpperFilters") is string[] arr)
            {
                return arr.Select(s => s.Trim()).Where(s => s.Length > 0).Take(20).ToList();
            }
        }
        catch
        {
            // Ignore.
        }
        return Array.Empty<string>();
    }

    private static int CountActiveMice()
    {
        var guid = GUID_DEVINTERFACE_MOUSE;
        var hDevInfo = SetupDiGetClassDevsW(ref guid, null, IntPtr.Zero, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (hDevInfo == IntPtr.Zero || hDevInfo == new IntPtr(-1)) return 0;

        try
        {
            var devData = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
            var count = 0;
            for (uint idx = 0; SetupDiEnumDeviceInfo(hDevInfo, idx, ref devData); idx++)
            {
                var pnpId = GetInstanceId(hDevInfo, ref devData);
                // Exclude RDP virtual mouse so remote desktop doesn't inflate the count.
                if (pnpId.StartsWith(@"ROOT\RDP_MOU", StringComparison.OrdinalIgnoreCase)) continue;
                count++;
            }
            return count;
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(hDevInfo);
        }
    }

    internal static string? TryGetDeviceLastSeen(string pnpId)
    {
        if (string.IsNullOrWhiteSpace(pnpId)) return null;
        if (CM_Locate_DevNodeW(out var devInst, pnpId, CM_LOCATE_DEVNODE_PHANTOM) != 0) return null;

        string? best = null;
        foreach (var candidate in new[]
        {
            ReadDeviceTimestamp(devInst, DEVPKEY_Device_LastArrivalDate),
            ReadDeviceTimestamp(devInst, DEVPKEY_Device_LastRemovalDate),
            ReadDeviceTimestamp(devInst, DEVPKEY_Device_FirstInstallDate),
        })
        {
            if (candidate is not null && (best is null || string.CompareOrdinal(candidate, best) > 0))
                best = candidate;
        }
        return best;
    }

    private static int IsPriorityRemoved(RemovedDeviceInfo d)
    {
        if (d.VendorId is not null && PriorityVendors.Contains(d.VendorId)) return 2;
        if (PriorityNameRegex().IsMatch(d.Name) || PriorityNameRegex().IsMatch(d.PnpId)) return 2;
        return d.Bus == "PCI" ? 1 : 0;
    }

    private static string? CleanInfLabel(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var semi = raw.LastIndexOf(';');
        var text = semi >= 0 && semi + 1 < raw.Length ? raw[(semi + 1)..] : raw;
        text = text.Trim();
        return text.Length > 0 ? text : null;
    }

    private static string GetInstanceId(IntPtr hDevInfo, ref SP_DEVINFO_DATA devData)
    {
        SetupDiGetDeviceInstanceIdW(hDevInfo, ref devData, null, 0, out var required);
        if (required == 0 || required > 4096) return string.Empty;
        var buf = new char[required];
        if (!SetupDiGetDeviceInstanceIdW(hDevInfo, ref devData, buf, required, out _)) return string.Empty;
        var len = Array.IndexOf(buf, '\0');
        return len >= 0 ? new string(buf, 0, len) : new string(buf);
    }

    private static string? GetStringProperty(IntPtr hDevInfo, ref SP_DEVINFO_DATA devData, uint prop)
    {
        SetupDiGetDeviceRegistryPropertyW(hDevInfo, ref devData, prop, out _, null, 0, out var required);
        if (required < 2 || required > 8192) return null;
        var buf = new byte[required];
        if (!SetupDiGetDeviceRegistryPropertyW(hDevInfo, ref devData, prop, out _, buf, required, out _)) return null;
        var text = System.Text.Encoding.Unicode.GetString(buf).TrimEnd('\0').Trim();
        return string.IsNullOrWhiteSpace(text) ? null : text;
    }

    private static string? ReadDeviceTimestamp(uint devInst, DEVPROPKEY propertyKey)
    {
        try
        {
            var key = propertyKey;
            uint size = 8;
            var buf = new byte[8];
            var cr = CM_Get_DevNode_PropertyW(devInst, ref key, out var propType, buf, ref size, 0);
            if (cr != 0 || propType != DEVPROP_TYPE_FILETIME || size != 8) return null;
            var fileTime = BitConverter.ToInt64(buf, 0);
            if (fileTime < MIN_VALID_FILETIME) return null;
            return DateTime.FromFileTimeUtc(fileTime).ToString("O");
        }
        catch
        {
            return null;
        }
    }

    private static string? MatchGroup(Regex rx, string input)
    {
        var m = rx.Match(input);
        return m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;
    }

    private static string Clamp(string s, int max) => s.Length > max ? s[..max] : s;

    private static string? ClampNullable(string? s, int max) =>
        string.IsNullOrWhiteSpace(s) ? null : (s.Length > max ? s[..max] : s);
}
