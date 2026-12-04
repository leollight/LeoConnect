using RemoteDesktop.Security;

namespace RemoteDesktop.Controller.Services;

public interface IClipboardService
{
    void SetText(string text);
}

public sealed class WpfClipboardService : IClipboardService
{
    public void SetText(string text)
    {
        System.Windows.Clipboard.SetText(text);
    }
}

public static class SafeClipboardHelper
{
    /// <summary>
    /// Copies <paramref name="rawValue"/> to the clipboard and returns a log/status message containing only
    /// <paramref name="maskedPreview"/> so raw tokens and recovery codes are never written to logs or UI banners.
    /// </summary>
    public static string CopySecretWithRedactedStatus(
        IClipboardService clipboard,
        string rawValue,
        string label,
        string maskedPreview)
    {
        ArgumentNullException.ThrowIfNull(clipboard);
        ArgumentException.ThrowIfNullOrWhiteSpace(rawValue);

        clipboard.SetText(rawValue);

        var safePreview = AuditSecretRedactor.Sanitize(maskedPreview);
        if (AuditSecretRedactor.ContainsSensitiveSecret(safePreview) || string.IsNullOrWhiteSpace(safePreview))
            safePreview = AuditSecretRedactor.MaskTokenPreview(rawValue);

        return $"Copied {label} ({safePreview}) to clipboard.";
    }
}
