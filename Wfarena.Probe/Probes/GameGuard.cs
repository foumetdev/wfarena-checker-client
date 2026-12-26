using System.Diagnostics;

namespace Wfarena.Probe.Probes;

/// <summary>
/// Hard safety guard: never opens a handle to the Warface process or its anti-cheat (MRAC),
/// and lets the one-shot checker require Warface to be closed before scanning.
/// </summary>
public static class GameGuard
{
    private static readonly string[] ProtectedNames = ["game", "warface", "mrac", "mracsvc", "mraclaunch"];

    public static bool IsProtectedProcessName(string processName)
    {
        var lower = processName.Trim().ToLowerInvariant();
        if (lower.EndsWith(".exe", StringComparison.Ordinal)) lower = lower[..^4];
        foreach (var p in ProtectedNames)
        {
            if (lower == p || lower.StartsWith("mrac", StringComparison.Ordinal)) return true;
        }
        return false;
    }

    public static bool IsWarfaceRunning()
    {
        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    var name = proc.ProcessName.ToLowerInvariant();
                    if (name == "game" || name == "warface") return true;
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch
        {
            return false;
        }
        return false;
    }
}
