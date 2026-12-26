using Wfarena.Probe.Models;

namespace Wfarena.Probe;

/// <summary>
/// Orchestrates all read-only probes into a single privacy-masked PcCheckReport.
/// Shared by the one-shot Wfarena.Checker CLI and the future background Wfarena.Agent.
/// </summary>
public static class PcCheckRunner
{
    public const string CheckerVersion = "0.2.4";

    public static PcCheckReport Collect(Action<string>? onProgress = null)
    {
        onProgress?.Invoke("Сбор параметров системы, защиты ядра и DMA...");
        var elevated = Probes.SystemIntegrityProbe.IsElevated();
        var warfaceRunning = Probes.GameGuard.IsWarfaceRunning();
        var system = Probes.SystemIntegrityProbe.Collect(warfaceRunning);

        onProgress?.Invoke("Расчёт обезличенного идентификатора оборудования (HWID)...");
        var hwidHash = Probes.HwidCollector.ComputeHash();

        onProgress?.Invoke("Сканирование PCIe, USB/HID, выдернутых устройств и фильтров ввода...");
        var pcie = Probes.HardwareDeviceProbe.CollectPcie();
        var usbHid = Probes.HardwareDeviceProbe.CollectUsbAndHid();
        var removed = Probes.HardwareDeviceProbe.CollectRemovedDevices(pcie, usbHid);
        var input = Probes.HardwareDeviceProbe.CollectInputIntegrity();

        onProgress?.Invoke("Проверка подписей загруженных драйверов и процессов...");
        var (drivers, processes) = Probes.DriverProcessProbe.Collect();

        onProgress?.Invoke("Проверка системных следов запуска (BAM, ShimCache, Prefetch, журналы)...");
        var traces = Probes.ExecutionTracesProbe.Collect();

        return new PcCheckReport(
            CheckerVersion: CheckerVersion,
            Elevated: elevated,
            HwidHash: hwidHash,
            CollectedAt: DateTime.UtcNow.ToString("O"),
            System: system,
            PcieDevices: pcie,
            UsbHidDevices: usbHid,
            RemovedDevices: removed,
            Input: input,
            Drivers: drivers,
            Processes: processes,
            Traces: traces
        );
    }
}
