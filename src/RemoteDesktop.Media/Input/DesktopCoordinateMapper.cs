namespace RemoteDesktop.Media.Input;

public sealed record ViewportPointMappingResult(
    bool IsInsideVideoArea,
    double NormalizedX,
    double NormalizedY,
    int MonitorPixelX,
    int MonitorPixelY,
    int VirtualDesktopX,
    int VirtualDesktopY,
    int SendInputNormalizedX,
    int SendInputNormalizedY);

/// <summary>
/// Maps Controller WPF viewport coordinates (including Stretch.Uniform letterboxing)
/// onto multi-monitor host desktop pixel coordinates and Win32 SendInput virtual-desktop [0..65535] space.
/// </summary>
public static class DesktopCoordinateMapper
{
    public static ViewportPointMappingResult MapViewportPoint(
        double pointerX,
        double pointerY,
        double viewportWidth,
        double viewportHeight,
        int remoteWidth,
        int remoteHeight,
        MonitorInfo targetMonitor,
        IReadOnlyList<MonitorInfo>? allMonitors = null)
    {
        ArgumentNullException.ThrowIfNull(targetMonitor);

        if (viewportWidth <= 0 || viewportHeight <= 0 || remoteWidth <= 0 || remoteHeight <= 0 ||
            !double.IsFinite(pointerX) || !double.IsFinite(pointerY))
        {
            return new ViewportPointMappingResult(false, 0, 0, targetMonitor.Left, targetMonitor.Top, targetMonitor.Left, targetMonitor.Top, 0, 0);
        }

        var scale = Math.Min(viewportWidth / remoteWidth, viewportHeight / remoteHeight);
        var renderedW = remoteWidth * scale;
        var renderedH = remoteHeight * scale;
        var offsetX = (viewportWidth - renderedW) * 0.5;
        var offsetY = (viewportHeight - renderedH) * 0.5;

        var inside = pointerX >= offsetX && pointerX <= offsetX + renderedW
            && pointerY >= offsetY && pointerY <= offsetY + renderedH;

        var normX = Math.Clamp((pointerX - offsetX) / Math.Max(1e-6, renderedW), 0.0, 1.0);
        var normY = Math.Clamp((pointerY - offsetY) / Math.Max(1e-6, renderedH), 0.0, 1.0);

        var desktop = MapNormalizedPointToDesktop(normX, normY, targetMonitor, allMonitors);
        return desktop with { IsInsideVideoArea = inside };
    }

    public static ViewportPointMappingResult MapNormalizedPointToDesktop(
        double normalizedX,
        double normalizedY,
        MonitorInfo targetMonitor,
        IReadOnlyList<MonitorInfo>? allMonitors = null)
    {
        ArgumentNullException.ThrowIfNull(targetMonitor);

        var normX = double.IsFinite(normalizedX) ? Math.Clamp(normalizedX, 0.0, 1.0) : 0.0;
        var normY = double.IsFinite(normalizedY) ? Math.Clamp(normalizedY, 0.0, 1.0) : 0.0;

        var monWidth = Math.Max(1, targetMonitor.Width);
        var monHeight = Math.Max(1, targetMonitor.Height);
        var pixelX = targetMonitor.Left + (int)Math.Round(normX * Math.Max(0, monWidth - 1));
        var pixelY = targetMonitor.Top + (int)Math.Round(normY * Math.Max(0, monHeight - 1));

        var monitors = allMonitors is { Count: > 0 } ? allMonitors : [targetMonitor];
        var vLeft = monitors.Min(m => m.Left);
        var vTop = monitors.Min(m => m.Top);
        var vRight = monitors.Max(m => m.Left + Math.Max(1, m.Width));
        var vBottom = monitors.Max(m => m.Top + Math.Max(1, m.Height));

        var vSpanX = Math.Max(1, (vRight - vLeft) - 1);
        var vSpanY = Math.Max(1, (vBottom - vTop) - 1);

        var sendInputX = (int)Math.Clamp(Math.Round(((double)(pixelX - vLeft) * 65535.0) / vSpanX), 0, 65535);
        var sendInputY = (int)Math.Clamp(Math.Round(((double)(pixelY - vTop) * 65535.0) / vSpanY), 0, 65535);

        return new ViewportPointMappingResult(
            IsInsideVideoArea: true,
            NormalizedX: normX,
            NormalizedY: normY,
            MonitorPixelX: pixelX,
            MonitorPixelY: pixelY,
            VirtualDesktopX: pixelX,
            VirtualDesktopY: pixelY,
            SendInputNormalizedX: sendInputX,
            SendInputNormalizedY: sendInputY);
    }
}
