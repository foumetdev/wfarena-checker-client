using System.Text.RegularExpressions;

namespace Wfarena.Probe.Probes;

/// <summary>Masks local Windows usernames in file paths before any data leaves the player's PC (152-ФЗ).</summary>
public static partial class PathMasker
{
    private static readonly string UserProfile =
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\');

    [GeneratedRegex(@"^\\Device\\HarddiskVolume\d+\\", RegexOptions.IgnoreCase)]
    private static partial Regex DeviceVolumeRegex();

    [GeneratedRegex(@"(?i)(?:[A-Z]:\\Users\\|\\Users\\)[^\\]+")]
    private static partial Regex UsersFolderRegex();

    public static string Sanitize(string raw, int maxLen = 250)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var s = raw.Trim();
        if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            s = @"C:\Windows\" + s[@"\SystemRoot\".Length..];
        else if (s.StartsWith(@"\??\", StringComparison.Ordinal))
            s = s[4..];
        else if (DeviceVolumeRegex().IsMatch(s))
            s = DeviceVolumeRegex().Replace(s, @"C:\");

        if (!string.IsNullOrEmpty(UserProfile) &&
            s.StartsWith(UserProfile, StringComparison.OrdinalIgnoreCase))
        {
            s = "%USERPROFILE%" + s[UserProfile.Length..];
        }
        else
        {
            s = UsersFolderRegex().Replace(s, "%USERPROFILE%");
        }

        return s.Length > maxLen ? s[..maxLen] : s;
    }
}
