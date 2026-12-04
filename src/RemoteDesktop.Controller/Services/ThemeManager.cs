using System.Windows;

namespace RemoteDesktop.Controller.Services;

public enum AppThemeMode
{
    Light = 0,
    Dark = 1
}

public static class ThemeManager
{
    public const string LightThemePackUri = "pack://application:,,,/LeoConnect.Controller;component/Styles/AdminTheme.xaml";
    public const string DarkThemePackUri = "pack://application:,,,/LeoConnect.Controller;component/Styles/DarkTheme.xaml";

    public static AppThemeMode ParseTheme(string? raw) =>
        string.Equals(raw?.Trim(), "Dark", StringComparison.OrdinalIgnoreCase)
            ? AppThemeMode.Dark
            : AppThemeMode.Light;

    public static string ToConfigString(AppThemeMode mode) =>
        mode == AppThemeMode.Dark ? "Dark" : "Light";

    public static AppThemeMode ApplyTheme(AppThemeMode mode, ResourceDictionary? targetDictionary = null)
    {
        var dict = targetDictionary ?? Application.Current?.Resources;
        if (dict is null)
            return mode;

        var targetUri = new Uri(mode == AppThemeMode.Dark ? DarkThemePackUri : LightThemePackUri, UriKind.Absolute);

        for (var i = dict.MergedDictionaries.Count - 1; i >= 0; i--)
        {
            var src = dict.MergedDictionaries[i].Source?.OriginalString ?? string.Empty;
            if (src.Contains("AdminTheme.xaml", StringComparison.OrdinalIgnoreCase)
                || src.Contains("DarkTheme.xaml", StringComparison.OrdinalIgnoreCase))
            {
                dict.MergedDictionaries.RemoveAt(i);
            }
        }

        // Always keep base AdminTheme (styles & converters), and layer DarkTheme brushes on top when Dark.
        if (mode == AppThemeMode.Dark)
        {
            dict.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri(LightThemePackUri, UriKind.Absolute) });
            dict.MergedDictionaries.Add(new ResourceDictionary { Source = targetUri });
        }
        else
        {
            dict.MergedDictionaries.Add(new ResourceDictionary { Source = targetUri });
        }

        return mode;
    }
}
