using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Windows;
using RemoteDesktop.Windows;

namespace RemoteDesktop.Host.Agent;

public partial class MainWindow : Window
{
    private readonly InteractiveSessionManager _manager = new();
    private readonly CancellationTokenSource _cts = new();
    private WindowsSystemTrayIcon? _trayIcon;
    private CaptureExclusionResult _captureExclusion = new(
        IsExcludedFromCapture: false,
        Mode: CaptureExclusionMode.NotApplicable,
        DiagnosticMessage: "Initializing capture mirror protection...");
    private bool _quietIdleMode;
    private bool _suppressQuietCheckboxEvent;
    private Window? _activeSessionPillWindow;
    private bool _isDarkTheme;
    private bool _isLocalCaptureActive;

    public MainWindow() : this(quietIdleMode: null)
    {
    }

    internal MainWindow(bool? quietIdleMode = null)
    {
        InitializeComponent();
        var forceShow = Environment.GetCommandLineArgs().Any(a =>
            string.Equals(a, "--show", StringComparison.OrdinalIgnoreCase)
            || string.Equals(a, "--diagnostics", StringComparison.OrdinalIgnoreCase));
        var ownerPrefs = HostPreferencesStore.Load();
        _quietIdleMode = quietIdleMode ?? (!forceShow && ownerPrefs.QuietBackgroundMode && Application.Current is not null);
        _suppressQuietCheckboxEvent = true;
        QuietBackgroundModeCheckBox.IsChecked = ownerPrefs.QuietBackgroundMode;
        _suppressQuietCheckboxEvent = false;
        if (_quietIdleMode)
        {
            ShowInTaskbar = false;
        }

        var caps = MediaPipelineCapabilities.Current;
        CapabilitiesText.Text =
            $"CaptureImplemented={caps.CaptureImplemented}, AudioImplemented={caps.AudioImplemented}, InputInjectionImplemented={caps.InputInjectionImplemented}, WebRtcMediaEngineImplemented={caps.WebRtcMediaEngineImplemented}";

        PopulateMonitorsAndFps();

        _manager.StatusChanged += msg => Dispatcher.Invoke(() =>
        {
            StatusText.Text = msg;
            _trayIcon?.UpdateTooltip($"Leo Connect Host — {msg}");
        });
        _manager.ActiveSessionChanged += (sessionId, perms) => Dispatcher.Invoke(() =>
        {
            ApplyCaptureExclusion();
            UpdateActiveControlBanner(sessionId, perms);
        });
        _manager.DiagnosticsUpdated += diag => Dispatcher.Invoke(() =>
        {
            var statusNote = string.IsNullOrWhiteSpace(diag.LastError) ? string.Empty : $" ({diag.LastError})";
            CaptureDiagText.Text =
                $"Provider={diag.ProviderName} | Monitor={diag.MonitorIndex} | {diag.Width}x{diag.Height} | Frames={diag.CapturedFrames} | FPS={diag.ActualFps} | Exclusion={_captureExclusion.Mode} | Status={diag.Status}{statusNote}";
        });

        _manager.FrameCaptured += (frame, _) => Dispatcher.Invoke(() =>
        {
            if (frame.Width <= 0 || frame.Height <= 0 || frame.BgraData.IsEmpty)
                return;

            if (!WindowCaptureExclusionHelper.ShouldRenderLocalPreview(_captureExclusion, isCaptureActive: true))
            {
                PreviewImage.Source = null;
                PreviewSuppressedNotice.Visibility = Visibility.Visible;
                return;
            }

            PreviewSuppressedNotice.Visibility = Visibility.Collapsed;
            var pixelBuffer = MemoryMarshal.TryGetArray(frame.BgraData, out var seg) && seg.Array is not null && seg.Offset == 0
                ? seg.Array
                : frame.BgraData.ToArray();

            var bmp = BitmapSource.Create(
                frame.Width,
                frame.Height,
                96,
                96,
                PixelFormats.Bgra32,
                null,
                pixelBuffer,
                frame.EffectiveStride);
            bmp.Freeze();
            PreviewImage.Source = bmp;
        });

        SourceInitialized += (_, _) => ApplyCaptureExclusion();
        StateChanged += (_, _) => ApplyCaptureExclusion();
        SizeChanged += (_, _) =>
        {
            if (IsLoaded)
                ApplyCaptureExclusion();
        };

        Loaded += (_, _) =>
        {
            SystemEvents.DisplaySettingsChanged += OnDisplaySettingsChanged;
            ApplyCaptureExclusion();
            InitializeSystemTrayIfEnabled();
            if (_quietIdleMode && ActiveControlBanner.Visibility != Visibility.Visible)
            {
                Hide();
            }
            _ = _manager.RunIpcClientLoopAsync(_cts.Token);
        };
        Closed += async (_, _) =>
        {
            SystemEvents.DisplaySettingsChanged -= OnDisplaySettingsChanged;
            CloseActiveSessionPill();
            _trayIcon?.Dispose();
            _trayIcon = null;
            await _manager.DisposeAsync();
            _cts.Cancel();
        };
    }

    private static SolidColorBrush BrushFromHex(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }

    private void InitializeSystemTrayIfEnabled()
    {
        if (_quietIdleMode)
            return;

        var prefs = HostPreferencesStore.Load();
        if (!prefs.ShowSystemTrayIcon || _trayIcon is not null)
            return;

        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == IntPtr.Zero)
            return;

        _trayIcon = new WindowsSystemTrayIcon(hwnd, null, "Leo Connect Host — Ready for Support");
    }

    private void QuietBackgroundModeCheckBox_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressQuietCheckboxEvent)
            return;

        var enabled = QuietBackgroundModeCheckBox.IsChecked == true;
        _quietIdleMode = enabled;
        try
        {
            var current = HostPreferencesStore.Load();
            HostPreferencesStore.Save(current with
            {
                QuietBackgroundMode = enabled,
                ShowSystemTrayIcon = enabled ? false : current.ShowSystemTrayIcon
            });
            StatusText.Text = enabled
                ? "Quiet Background Mode enabled: no taskbar window or tray icon will remain while running in the background."
                : "Standard Host window mode enabled.";
        }
        catch
        {
            // Non-fatal if ProgramData is read-only for standard user.
        }
    }

    private void ShowOrUpdateActiveSessionPill(string summaryText)
    {
        if (!IsLoaded)
            return;

        CloseActiveSessionPill();

        var pillBorder = new Border
        {
            Background = BrushFromHex("#991B1B"),
            BorderBrush = BrushFromHex("#F87171"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(18),
            Padding = new Thickness(14, 6, 10, 6)
        };
        var row = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        row.Children.Add(new TextBlock
        {
            Text = summaryText,
            Foreground = Brushes.White,
            FontSize = 11.5,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 12, 0)
        });
        var stopBtn = new Button
        {
            Content = "Stop & Revoke",
            Background = BrushFromHex("#DC2626"),
            Foreground = Brushes.White,
            BorderBrush = BrushFromHex("#FCA5A5"),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(10, 3, 10, 3),
            FontSize = 11,
            FontWeight = FontWeights.Bold,
            Cursor = System.Windows.Input.Cursors.Hand
        };
        stopBtn.Click += async (_, _) =>
        {
            stopBtn.IsEnabled = false;
            await _manager.RequestLocalStopAndRevokeAsync("Stopped and revoked immediately via Host privacy indicator.");
        };
        row.Children.Add(stopBtn);
        pillBorder.Child = row;

        var pill = new Window
        {
            WindowStyle = WindowStyle.None,
            AllowsTransparency = true,
            Background = Brushes.Transparent,
            ShowInTaskbar = false,
            Topmost = true,
            ResizeMode = ResizeMode.NoResize,
            SizeToContent = SizeToContent.WidthAndHeight,
            ShowActivated = false,
            Content = pillBorder
        };
        pill.SourceInitialized += (_, _) =>
        {
            var hwnd = new WindowInteropHelper(pill).Handle;
            if (hwnd != IntPtr.Zero)
                WindowCaptureExclusionHelper.TryExcludeWindowFromCapture(hwnd);
        };
        pill.Loaded += (_, _) =>
        {
            var area = SystemParameters.WorkArea;
            pill.Left = area.Left + Math.Max(12, (area.Width - pill.ActualWidth) / 2.0);
            pill.Top = area.Top + 10;
        };
        _activeSessionPillWindow = pill;
        pill.Show();
    }

    private void CloseActiveSessionPill()
    {
        if (_activeSessionPillWindow is not null)
        {
            try { _activeSessionPillWindow.Close(); } catch { }
            _activeSessionPillWindow = null;
        }
    }

    internal CaptureExclusionResult LastCaptureExclusionResult => _captureExclusion;

    internal CaptureExclusionResult ApplyCaptureExclusion(IWindowDisplayAffinityAdapter? adapter = null)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        _captureExclusion = WindowCaptureExclusionHelper.TryExcludeWindowFromCapture(hwnd, adapter);
        CaptureExclusionBadgeText.Text = _captureExclusion.DiagnosticMessage;

        if (_isLocalCaptureActive && !WindowCaptureExclusionHelper.ShouldRenderLocalPreview(_captureExclusion, isCaptureActive: true))
        {
            PreviewImage.Source = null;
            PreviewSuppressedNotice.Visibility = Visibility.Visible;
        }
        else
        {
            PreviewSuppressedNotice.Visibility = Visibility.Collapsed;
        }

        return _captureExclusion;
    }

    private void HostThemeToggleButton_Click(object sender, RoutedEventArgs e)
    {
        _isDarkTheme = !_isDarkTheme;
        Resources["HostWindowBgBrush"] = BrushFromHex(_isDarkTheme ? "#111827" : "#F4F6FA");
        Resources["HostCardBgBrush"] = BrushFromHex(_isDarkTheme ? "#1F2937" : "#FFFFFF");
        Resources["HostCardBorderBrush"] = BrushFromHex(_isDarkTheme ? "#374151" : "#E2E8F0");
        Resources["HostTextBrush"] = BrushFromHex(_isDarkTheme ? "#F8FAFC" : "#0F172A");
        Resources["HostMutedBrush"] = BrushFromHex(_isDarkTheme ? "#94A3B8" : "#475569");
        Resources["HostSubtleBgBrush"] = BrushFromHex(_isDarkTheme ? "#0F172A" : "#F8FAFC");
        HostThemeToggleButton.Content = _isDarkTheme ? "Light Mode" : "Dark Mode";
    }

    private void OnDisplaySettingsChanged(object? sender, EventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            PopulateMonitors();
            ApplyCaptureExclusion();
        });
    }

    private void PopulateMonitors()
    {
        var previousIndex = MonitorCombo.SelectedIndex;
        var monitors = _manager.EnumerateMonitors();
        MonitorCombo.Items.Clear();
        foreach (var m in monitors)
        {
            MonitorCombo.Items.Add($"{m.Index}: {m.DeviceName} ({m.Width}x{m.Height}{(m.IsPrimary ? ", Primary" : string.Empty)})");
        }
        if (MonitorCombo.Items.Count > 0)
            MonitorCombo.SelectedIndex = previousIndex >= 0 && previousIndex < MonitorCombo.Items.Count ? previousIndex : 0;
    }

    private void PopulateMonitorsAndFps()
    {
        PopulateMonitors();
        FpsCombo.ItemsSource = new[] { 5, 10, 15, 30 };
        FpsCombo.SelectedItem = 10;
    }

    private async void StartCaptureTestButton_Click(object sender, RoutedEventArgs e)
    {
        var monIdx = Math.Max(0, MonitorCombo.SelectedIndex);
        var fps = FpsCombo.SelectedItem is int f ? f : 10;
        StartCaptureTestButton.IsEnabled = false;
        StopCaptureTestButton.IsEnabled = false;
        _isLocalCaptureActive = true;
        ApplyCaptureExclusion();
        try
        {
            await _manager.StartLocalDiagnosticCaptureAsync(monIdx, fps);
            StopCaptureTestButton.IsEnabled = true;
        }
        catch (Exception ex)
        {
            _isLocalCaptureActive = false;
            StartCaptureTestButton.IsEnabled = true;
            CaptureDiagText.Text = $"Failed to start capture: {ex.Message}";
        }
    }

    private async void StopCaptureTestButton_Click(object sender, RoutedEventArgs e)
    {
        StopCaptureTestButton.IsEnabled = false;
        try
        {
            _isLocalCaptureActive = false;
            await _manager.StopLocalDiagnosticCaptureAsync();
            PreviewImage.Source = null;
            PreviewSuppressedNotice.Visibility = Visibility.Collapsed;
            CaptureDiagText.Text = "Capture stopped.";
        }
        finally
        {
            StartCaptureTestButton.IsEnabled = true;
        }
    }

    internal void UpdateActiveControlBanner(Guid? sessionId, DevicePermission permissions)
    {
        if (sessionId is not Guid sid || sid == Guid.Empty)
        {
            FriendlyHeadlineText.Text = "This computer is ready for authorised remote access";
            ActiveControlBanner.Visibility = Visibility.Collapsed;
            CloseActiveSessionPill();
            if (_quietIdleMode && IsLoaded)
            {
                ShowInTaskbar = false;
                Hide();
            }
            return;
        }

        var isAdminController = AppRoles.IsAdministrator(_manager.ActiveControllerRole);
        var controllerLabel = string.IsNullOrWhiteSpace(_manager.ActiveControllerIdentity)
            ? string.Empty
            : isAdminController
                ? $"Administrator: {_manager.ActiveControllerIdentity} | "
                : $"Controller: {_manager.ActiveControllerIdentity} ({_manager.ActiveControllerRole ?? AppRoles.Controller}) | ";

        FriendlyHeadlineText.Text = isAdminController
            ? $"An Administrator ({_manager.ActiveControllerIdentity}) has an active remote session"
            : "A remote support session is currently active";

        var canControl = permissions.HasFlag(DevicePermission.ControlMouse) || permissions.HasFlag(DevicePermission.ControlKeyboard);
        var canClipboard = permissions.HasFlag(DevicePermission.ClipboardAccess);
        var canFileTransfer = permissions.HasFlag(DevicePermission.FileTransfer);
        var canAudio = permissions.HasFlag(DevicePermission.AudioAccess);
        ActiveControlDetailsText.Text =
            $"{controllerLabel}Session {sid} | Screen: On | Control: {(canControl ? "Enabled" : "Disabled")} | Clipboard: {(canClipboard ? "Enabled" : "Disabled")} | Files: {(canFileTransfer ? "Enabled" : "Disabled")} | Audio: {(canAudio ? "Enabled" : "Disabled")} | Mic: Blocked";
        ActiveControlBanner.Visibility = Visibility.Visible;

        if (_quietIdleMode)
        {
            if (IsLoaded)
            {
                ShowInTaskbar = false;
                if (IsVisible) Hide();
                var who = string.IsNullOrWhiteSpace(_manager.ActiveControllerIdentity) ? "Authorised Operator" : _manager.ActiveControllerIdentity;
                ShowOrUpdateActiveSessionPill($"Leo Connect Shared Screen Active — {who}");
            }
            else
            {
                ShowInTaskbar = true;
            }
        }
    }

    private async void StopRevokeSessionButton_Click(object sender, RoutedEventArgs e)
    {
        StopRevokeSessionButton.IsEnabled = false;
        try
        {
            await _manager.RequestLocalStopAndRevokeAsync("Stopped and revoked immediately via local Host Agent banner.");
        }
        finally
        {
            StopRevokeSessionButton.IsEnabled = true;
        }
    }
}
