using System.Text.Json;

namespace RemoteDesktop.Windows;

/// <summary>
/// Non-secret computer-owner preferences for LeoConnect Host.
/// Stored separately from HostSecrets so the interactive desktop Agent can read
/// owner-controlled Quiet Background Mode settings without relaxing secret ACLs.
/// </summary>
public sealed record HostOwnerPreferences(
    bool QuietBackgroundMode = true,
    bool ShowSystemTrayIcon = false,
    DateTimeOffset? UpdatedAtUtc = null);

public static class HostPreferencesStore
{
    public const string FileName = "host-preferences.json";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    public static string GetDefaultPath()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        return Path.Combine(baseDir, "RemoteDesktop", FileName);
    }

    public static HostOwnerPreferences Load(string? pathOverride = null)
    {
        var path = string.IsNullOrWhiteSpace(pathOverride) ? GetDefaultPath() : Path.GetFullPath(pathOverride);
        try
        {
            if (File.Exists(path))
            {
                var loaded = JsonSerializer.Deserialize<HostOwnerPreferences>(File.ReadAllText(path), JsonOptions);
                if (loaded is not null)
                    return loaded;
            }
        }
        catch
        {
            // Fall back cleanly to safe defaults if file is missing or unreadable.
        }

        return new HostOwnerPreferences();
    }

    public static void Save(HostOwnerPreferences preferences, string? pathOverride = null)
    {
        var path = string.IsNullOrWhiteSpace(pathOverride) ? GetDefaultPath() : Path.GetFullPath(pathOverride);
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        var stamped = preferences with { UpdatedAtUtc = DateTimeOffset.UtcNow };
        File.WriteAllText(path, JsonSerializer.Serialize(stamped, JsonOptions));
    }
}
