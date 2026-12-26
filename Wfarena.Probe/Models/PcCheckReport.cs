using System.Text.Json.Serialization;

namespace Wfarena.Probe.Models;

public sealed record PcCheckSubmitRequest(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("report")] PcCheckReport Report
);

public sealed record PcCheckReport(
    [property: JsonPropertyName("checkerVersion")] string CheckerVersion,
    [property: JsonPropertyName("elevated")] bool Elevated,
    [property: JsonPropertyName("hwidHash")] string HwidHash,
    [property: JsonPropertyName("collectedAt")] string CollectedAt,
    [property: JsonPropertyName("system")] SystemIntegrityInfo System,
    [property: JsonPropertyName("pcieDevices")] IReadOnlyList<PcieDeviceInfo> PcieDevices,
    [property: JsonPropertyName("usbHidDevices")] IReadOnlyList<UsbHidDeviceInfo> UsbHidDevices,
    [property: JsonPropertyName("removedDevices")] IReadOnlyList<RemovedDeviceInfo> RemovedDevices,
    [property: JsonPropertyName("input")] InputIntegrityInfo Input,
    [property: JsonPropertyName("drivers")] IReadOnlyList<DriverInfo> Drivers,
    [property: JsonPropertyName("processes")] IReadOnlyList<ProcessInfo> Processes,
    [property: JsonPropertyName("traces")] ExecutionTracesInfo Traces
);

public sealed record SystemIntegrityInfo(
    [property: JsonPropertyName("osCaption")] string OsCaption,
    [property: JsonPropertyName("osBuild")] string OsBuild,
    [property: JsonPropertyName("uptimeMinutes")] int UptimeMinutes,
    [property: JsonPropertyName("secureBoot")] bool? SecureBoot,
    [property: JsonPropertyName("testSigning")] bool TestSigning,
    [property: JsonPropertyName("kernelDebug")] bool KernelDebug,
    [property: JsonPropertyName("hvciEnabled")] bool? HvciEnabled,
    [property: JsonPropertyName("kernelDmaProtection")] bool? KernelDmaProtection,
    [property: JsonPropertyName("defenderEnabled")] bool? DefenderEnabled,
    [property: JsonPropertyName("warfaceRunning")] bool WarfaceRunning
);

public sealed record PcieDeviceInfo(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("pnpId")] string PnpId,
    [property: JsonPropertyName("vendorId")] string? VendorId,
    [property: JsonPropertyName("deviceId")] string? DeviceId,
    [property: JsonPropertyName("subsystemId")] string? SubsystemId,
    [property: JsonPropertyName("deviceClass")] string? DeviceClass,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("problemCode")] int ProblemCode,
    [property: JsonPropertyName("driverProvider")] string? DriverProvider,
    [property: JsonPropertyName("firstInstallDate")] string? FirstInstallDate = null,
    [property: JsonPropertyName("lastArrivalDate")] string? LastArrivalDate = null
);

public sealed record UsbHidDeviceInfo(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("pnpId")] string PnpId,
    [property: JsonPropertyName("vendorId")] string? VendorId,
    [property: JsonPropertyName("deviceId")] string? DeviceId,
    [property: JsonPropertyName("service")] string? Service,
    [property: JsonPropertyName("firstInstallDate")] string? FirstInstallDate = null,
    [property: JsonPropertyName("lastArrivalDate")] string? LastArrivalDate = null
);

public sealed record RemovedDeviceInfo(
    [property: JsonPropertyName("bus")] string Bus,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("pnpId")] string PnpId,
    [property: JsonPropertyName("vendorId")] string? VendorId,
    [property: JsonPropertyName("deviceId")] string? DeviceId,
    [property: JsonPropertyName("service")] string? Service,
    [property: JsonPropertyName("firstInstallDate")] string? FirstInstallDate = null,
    [property: JsonPropertyName("lastArrivalDate")] string? LastArrivalDate = null,
    [property: JsonPropertyName("lastRemovalDate")] string? LastRemovalDate = null
);

public sealed record InputIntegrityInfo(
    [property: JsonPropertyName("mouseUpperFilters")] IReadOnlyList<string> MouseUpperFilters,
    [property: JsonPropertyName("keyboardUpperFilters")] IReadOnlyList<string> KeyboardUpperFilters,
    [property: JsonPropertyName("activeMouseCount")] int ActiveMouseCount
);

public sealed record DriverInfo(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("signed")] bool? Signed,
    [property: JsonPropertyName("signer")] string? Signer,
    [property: JsonPropertyName("sha256")] string? Sha256
);

public sealed record ProcessInfo(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("path")] string? Path,
    [property: JsonPropertyName("signed")] bool? Signed,
    [property: JsonPropertyName("signer")] string? Signer
);

public sealed record ExecutionTracesInfo(
    [property: JsonPropertyName("bamRecent")] IReadOnlyList<BamEntryInfo> BamRecent,
    [property: JsonPropertyName("prefetchCount")] int? PrefetchCount,
    [property: JsonPropertyName("prefetchNewestAt")] string? PrefetchNewestAt,
    [property: JsonPropertyName("prefetchOldestAt")] string? PrefetchOldestAt,
    [property: JsonPropertyName("prefetchSuspicious")] IReadOnlyList<string> PrefetchSuspicious,
    [property: JsonPropertyName("usbHistory")] IReadOnlyList<UsbHistoryEntry> UsbHistory,
    [property: JsonPropertyName("eventLogCleared")] IReadOnlyList<EventLogClearInfo> EventLogCleared,
    [property: JsonPropertyName("shimCache")] IReadOnlyList<ShimCacheEntryInfo>? ShimCache = null
);

public sealed record ShimCacheEntryInfo(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("modifiedAt")] string? ModifiedAt
);

public sealed record BamEntryInfo(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("executedAt")] string ExecutedAt
);

public sealed record UsbHistoryEntry(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("lastSeen")] string? LastSeen
);

public sealed record EventLogClearInfo(
    [property: JsonPropertyName("log")] string Log,
    [property: JsonPropertyName("eventId")] int EventId,
    [property: JsonPropertyName("at")] string At
);

[JsonSourceGenerationOptions(WriteIndented = false)]
[JsonSerializable(typeof(PcCheckSubmitRequest))]
[JsonSerializable(typeof(PcCheckReport))]
public sealed partial class PcCheckJsonContext : JsonSerializerContext;
