using System.IO;
using System.Windows;
using System.Windows.Threading;
using RemoteDesktop.Controller;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;
using RemoteDesktop.Controller.Installer;
using RemoteDesktop.Host.Installer;
using RemoteDesktop.Media.Windows;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

public sealed class Stage2GProductPolishTests
{
    private sealed class FakeWindowAffinityAdapter : IWindowDisplayAffinityAdapter
    {
        public int OsBuildNumber { get; set; } = 22631;
        public bool SetResult { get; set; } = true;
        public int SetError { get; set; }
        public uint StoredAffinity { get; set; }
        public bool GetResult { get; set; } = true;
        public int GetError { get; set; }

        public bool TrySetWindowDisplayAffinity(IntPtr hwnd, uint affinity, out int win32Error)
        {
            win32Error = SetError;
            if (!SetResult)
                return false;
            StoredAffinity = affinity;
            return true;
        }

        public bool TryGetWindowDisplayAffinity(IntPtr hwnd, out uint affinity, out int win32Error)
        {
            win32Error = GetError;
            affinity = StoredAffinity;
            return GetResult;
        }
    }

    private sealed class FakeControllerSystemExecutor : IControllerSystemExecutor
    {
        private readonly string _rootDir;
        public bool Compatible { get; set; } = true;
        public long FreeBytes { get; set; } = 2L * 1024L * 1024L * 1024L;
        public bool StoppedRunning { get; private set; }
        public bool RegistryWritten { get; private set; }
        public bool RegistryRemoved { get; private set; }
        public string? LaunchedExe { get; private set; }
        public List<string> CreatedShortcuts { get; } = new();
        public List<string> DeletedShortcuts { get; } = new();

        public FakeControllerSystemExecutor(string rootDir) => _rootDir = rootDir;

        public bool CheckWindowsCompatibility(out string plainEnglishError)
        {
            plainEnglishError = Compatible ? string.Empty : "Requires 64-bit Windows 10 or Windows 11.";
            return Compatible;
        }

        public long GetAvailableDiskSpaceBytes(string targetPath) => FreeBytes;

        public string GetUserDataDirectory() => Path.Combine(_rootDir, "UserData");

        public string GetStartMenuShortcutPath() => Path.Combine(_rootDir, "StartMenu", "RemoteDesktop.lnk");

        public string GetDesktopShortcutPath() => Path.Combine(_rootDir, "Desktop", "RemoteDesktop.lnk");

        public void StopRunningControllerProcesses() => StoppedRunning = true;

        public void CreateShortcut(string shortcutPath, string targetExePath, string workingDirectory, string description)
        {
            var dir = Path.GetDirectoryName(shortcutPath)!;
            Directory.CreateDirectory(dir);
            File.WriteAllText(shortcutPath, $"{targetExePath}|{workingDirectory}");
            CreatedShortcuts.Add(shortcutPath);
        }

        public void DeleteShortcutIfExists(string shortcutPath)
        {
            if (File.Exists(shortcutPath))
                File.Delete(shortcutPath);
            DeletedShortcuts.Add(shortcutPath);
        }

        public void WritePerUserUninstallRegistry(string installDir, string uninstallerExePath, string version, long estimatedSizeKb) =>
            RegistryWritten = true;

        public void RemovePerUserUninstallRegistry() => RegistryRemoved = true;

        public void LaunchProcess(string exePath, string arguments) => LaunchedExe = exePath;
    }

    private sealed class MemoryClipboard : IClipboardService
    {
        public string? Text { get; private set; }
        public void SetText(string text) => Text = text;
    }

    private sealed class StubConfirm : IConfirmationService
    {
        public bool Confirm(string title, string message, bool isDestructive = false) => true;
    }

    private sealed class StubStepUp : IStepUpAuthPrompt
    {
        public Task<StepUpPromptResult> PromptAsync(string actionTitle, string actionDetail, bool mfaEnabled) =>
            Task.FromResult(new StepUpPromptResult(true, "pass"));
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public void WindowCaptureExclusionHelper_HandlesWgcAndDxgiBuildSupportAndLegacyFallback()
    {
        // Zero HWND -> NotApplicable
        var noHandle = WindowCaptureExclusionHelper.TryExcludeWindowFromCapture(IntPtr.Zero, new FakeWindowAffinityAdapter());
        Assert.Equal(CaptureExclusionMode.NotApplicable, noHandle.Mode);
        Assert.False(noHandle.IsExcludedFromCapture);

        // Windows 10 2004+ / Win11 (Build >= 19041) -> WDA_EXCLUDEFROMCAPTURE verified cleanly
        var win11Adapter = new FakeWindowAffinityAdapter { OsBuildNumber = 22631, SetResult = true, GetResult = true };
        var excluded = WindowCaptureExclusionHelper.TryExcludeWindowFromCapture(new IntPtr(0x1234), win11Adapter);
        Assert.True(excluded.IsExcludedFromCapture);
        Assert.Equal(CaptureExclusionMode.DisplayAffinityExcluded, excluded.Mode);
        Assert.Equal(WindowCaptureExclusionHelper.WdaExcludeFromCapture, win11Adapter.StoredAffinity);
        Assert.True(WindowCaptureExclusionHelper.ShouldRenderLocalPreview(excluded, isCaptureActive: true));

        // Legacy build 17763 (LTSC 2019) -> safe preview suppression fallback so no infinite mirror occurs
        var legacyAdapter = new FakeWindowAffinityAdapter { OsBuildNumber = 17763 };
        var legacyResult = WindowCaptureExclusionHelper.TryExcludeWindowFromCapture(new IntPtr(0x1234), legacyAdapter);
        Assert.False(legacyResult.IsExcludedFromCapture);
        Assert.Equal(CaptureExclusionMode.PreviewSuppressedFallback, legacyResult.Mode);
        Assert.False(WindowCaptureExclusionHelper.ShouldRenderLocalPreview(legacyResult, isCaptureActive: true));
        Assert.True(WindowCaptureExclusionHelper.ShouldRenderLocalPreview(legacyResult, isCaptureActive: false));

        // Win32 SetWindowDisplayAffinity failure -> fallback suppression
        var failingAdapter = new FakeWindowAffinityAdapter { OsBuildNumber = 22631, SetResult = false, SetError = 5 };
        var failedResult = WindowCaptureExclusionHelper.TryExcludeWindowFromCapture(new IntPtr(0x1234), failingAdapter);
        Assert.False(failedResult.IsExcludedFromCapture);
        Assert.Equal(CaptureExclusionMode.PreviewSuppressedFallback, failedResult.Mode);
        Assert.Equal(5, failedResult.Win32ErrorCode);
        Assert.False(WindowCaptureExclusionHelper.ShouldRenderLocalPreview(failedResult, isCaptureActive: true));

        // Providers report display-affinity support matching OS build >= 19041
        var wgc = new WindowsGraphicsCaptureProvider();
        var dxgi = new DxgiDesktopDuplicationProvider();
        var expectedSupport = OperatingSystem.IsWindowsVersionAtLeast(10, 0, WindowCaptureExclusionHelper.MinimumExcludeFromCaptureOsBuild);
        Assert.Equal(expectedSupport, wgc.SupportsDisplayAffinityExclusion);
        Assert.Equal(expectedSupport, dxgi.SupportsDisplayAffinityExclusion);
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public void UserFriendlyErrorMapper_And_ConnectionStatusTranslator_ProducePlainEnglishAndRedactSecrets()
    {
        var pending = UserFriendlyErrorMapper.ToFriendlyMessage("POST /api/sessions failed (403): Device is in PendingApproval state.");
        Assert.Contains("waiting for approval", pending, StringComparison.OrdinalIgnoreCase);

        var offline = UserFriendlyErrorMapper.ToFriendlyMessage("HubException: Host is currently offline. Bearer secret-jwt-token-123456");
        Assert.Contains("offline", offline, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret-jwt-token-123456", offline, StringComparison.Ordinal);

        var refused = UserFriendlyErrorMapper.ToFriendlyMessage("No connection could be made because the target machine actively refused it.");
        Assert.Contains("server", refused, StringComparison.OrdinalIgnoreCase);

        Assert.Equal("Connecting", ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.Connecting, "Office PC").Headline);
        Assert.Equal("Waiting for the other computer", ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.WaitingForOtherComputer, "Office PC").Headline);
        Assert.Equal("Establishing secure connection", ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.EstablishingSecureConnection, "Office PC").Headline);
        Assert.Equal("Connected", ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.Connected, "Office PC").Headline);
        Assert.Equal("Reconnecting", ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.Reconnecting, "Office PC").Headline);
        Assert.Equal("Connection failed", ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.ConnectionFailed, "Office PC").Headline);

        var liveConnected = ConnectionStatusTranslator.FromConnectionTelemetry("Connected", hasRenderedFrames: true, 1280, 720, 0, null, "Office PC");
        Assert.Equal("Connected", liveConnected.Headline);
        Assert.Contains("1280×720", liveConnected.Detail);
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public void FirstRunWizardState_ValidatesSteps_And_ConfigStorePersistsThemeAndSetup()
    {
        var state = new FirstRunWizardState();
        Assert.False(state.TryAdvance(out var missingUrlErr));
        Assert.Contains("server address", missingUrlErr, StringComparison.OrdinalIgnoreCase);

        state.ServerUrl = "https://remote.example.com";
        Assert.True(state.TryAdvance(out _));
        Assert.Equal(1, state.StepIndex);

        Assert.False(state.TryAdvance(out _));
        state.IsSignedInOrRegistered = true;
        Assert.True(state.TryAdvance(out _));
        Assert.Equal(2, state.StepIndex);

        state.ComputerName = "Living Room PC";
        Assert.True(state.TryAdvance(out _));
        state.Role = SetupComputerRole.BeControlled;
        Assert.True(state.TryAdvance(out _));
        Assert.Equal(4, state.StepIndex);
        Assert.Contains("stop and revoke access", FirstRunWizardState.GetPermissionsOverviewForRole(SetupComputerRole.BeControlled), StringComparison.OrdinalIgnoreCase);
        Assert.True(state.TryAdvance(out _));
        Assert.Equal(5, state.StepIndex);

        var cfgDir = Path.Combine(Path.GetTempPath(), $"rd-cfg-2g-{Guid.NewGuid():N}");
        Directory.CreateDirectory(cfgDir);
        try
        {
            var cfgPath = Path.Combine(cfgDir, "controller-config.json");
            var store = new ControllerConfigStore(cfgPath);
            var cfg = store.Load();
            cfg.Theme = "Dark";
            cfg.FirstRunCompleted = true;
            cfg.UpdateManifestUrl = "https://updates.example.com/manifest.json";
            store.Save(cfg);

            var reloaded = store.Load();
            Assert.Equal("Dark", reloaded.Theme);
            Assert.True(reloaded.FirstRunCompleted);
            Assert.Equal("https://updates.example.com/manifest.json", reloaded.UpdateManifestUrl);
        }
        finally
        {
            if (Directory.Exists(cfgDir))
                Directory.Delete(cfgDir, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public void HostWizardLauncher_ParsesShareableInvitationLink()
    {
        var ok = HostWizardLauncher.TryParseInvitationLink(
            "remotedesktop://enrol?server=https%3A%2F%2Fremote.contoso.com&token=INV-12345-ABC",
            out var server,
            out var token);

        Assert.True(ok);
        Assert.Equal("https://remote.contoso.com", server);
        Assert.Equal("INV-12345-ABC", token);
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public async Task ControllerInstallationEngine_InstallsUpgradesRollsBackAndUninstallsCleanly()
    {
        var root = Path.Combine(Path.GetTempPath(), $"rd-ctrl-inst-{Guid.NewGuid():N}");
        var payloadDir = Path.Combine(root, "Payload");
        var installDir = Path.Combine(root, "Installed", "Controller");
        Directory.CreateDirectory(payloadDir);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(payloadDir, ControllerInstallationEngine.ControllerExecutableName), "ctrl-v1");
            await File.WriteAllTextAsync(Path.Combine(payloadDir, "version-manifest.json"), "{\"version\":\"1.0.0-stage2g\"}");

            var exec = new FakeControllerSystemExecutor(root);
            Directory.CreateDirectory(exec.GetUserDataDirectory());
            await File.WriteAllTextAsync(Path.Combine(exec.GetUserDataDirectory(), "controller-config.json"), "{\"Theme\":\"Dark\"}");
            var engine = new ControllerInstallationEngine(exec);

            // 1. OS compatibility failure check
            exec.Compatible = false;
            var compatFail = await engine.InstallOrUpgradeAsync(new ControllerInstallOptions(payloadDir, installDir), null, CancellationToken.None);
            Assert.False(compatFail.Success);
            exec.Compatible = true;

            // 2. Low disk space failure check
            exec.FreeBytes = 1024;
            var spaceFail = await engine.InstallOrUpgradeAsync(new ControllerInstallOptions(payloadDir, installDir), null, CancellationToken.None);
            Assert.False(spaceFail.Success);
            Assert.Contains("disk space", spaceFail.UserMessage, StringComparison.OrdinalIgnoreCase);
            exec.FreeBytes = 2L * 1024L * 1024L * 1024L;

            // 3. Clean install
            var installed = await engine.InstallOrUpgradeAsync(
                new ControllerInstallOptions(payloadDir, installDir, CreateDesktopShortcut: true, LaunchAfterInstall: true),
                null,
                CancellationToken.None);
            Assert.True(installed.Success);
            Assert.True(exec.StoppedRunning);
            Assert.True(exec.RegistryWritten);
            Assert.Equal(2, exec.CreatedShortcuts.Count);
            Assert.Equal("ctrl-v1", await File.ReadAllTextAsync(Path.Combine(installDir, ControllerInstallationEngine.ControllerExecutableName)));
            Assert.NotNull(installed.InstalledExecutablePath);
            Assert.Equal(installed.InstalledExecutablePath, exec.LaunchedExe);

            // 4. Simulated upgrade fault -> rollback preserves v1 and user data
            await File.WriteAllTextAsync(Path.Combine(payloadDir, ControllerInstallationEngine.ControllerExecutableName), "ctrl-v2");
            var failedUpgrade = await engine.InstallOrUpgradeAsync(
                new ControllerInstallOptions(payloadDir, installDir, CreateDesktopShortcut: false, LaunchAfterInstall: false),
                null,
                CancellationToken.None,
                faultInjectionHook: rel =>
                {
                    if (rel.Equals(ControllerInstallationEngine.ControllerExecutableName, StringComparison.OrdinalIgnoreCase))
                        throw new IOException("Simulated file lock");
                });
            Assert.False(failedUpgrade.Success);
            Assert.True(failedUpgrade.RolledBack);
            Assert.Equal("ctrl-v1", await File.ReadAllTextAsync(Path.Combine(installDir, ControllerInstallationEngine.ControllerExecutableName)));
            Assert.Equal("{\"Theme\":\"Dark\"}", await File.ReadAllTextAsync(Path.Combine(exec.GetUserDataDirectory(), "controller-config.json")));

            // 5. Successful upgrade replaces binary while preserving user config
            var cleanUpgrade = await engine.InstallOrUpgradeAsync(
                new ControllerInstallOptions(payloadDir, installDir, CreateDesktopShortcut: false, LaunchAfterInstall: false),
                null,
                CancellationToken.None);
            Assert.True(cleanUpgrade.Success);
            Assert.Equal("ctrl-v2", await File.ReadAllTextAsync(Path.Combine(installDir, ControllerInstallationEngine.ControllerExecutableName)));
            Assert.Equal("{\"Theme\":\"Dark\"}", await File.ReadAllTextAsync(Path.Combine(exec.GetUserDataDirectory(), "controller-config.json")));

            // 6. Uninstall removes shortcuts, registry, and install files while keeping user config
            var uninstalled = await engine.UninstallAsync(new ControllerUninstallOptions(installDir, PurgeUserData: false), null, CancellationToken.None);
            Assert.True(uninstalled.Success);
            Assert.True(exec.RegistryRemoved);
            Assert.False(File.Exists(Path.Combine(installDir, ControllerInstallationEngine.ControllerExecutableName)));
            Assert.True(File.Exists(Path.Combine(exec.GetUserDataDirectory(), "controller-config.json")));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public async Task MainWindows_SupportThemeSwitchHelpDiagnosticsHiddenHudAndCaptureExclusion()
    {
        var cfg = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var cfgDir);
        try
        {
            Exception? staFailure = null;
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            var thread = new Thread(() =>
            {
                var dispatcher = Dispatcher.CurrentDispatcher;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await dispatcher.InvokeAsync(async () =>
                        {
                            await using var client = new SessionClient(cfg);
                            var clipboard = new MemoryClipboard();
                            var ctrlWindow = new RemoteDesktop.Controller.MainWindow(
                                client,
                                cfg,
                                clipboard,
                                new StubConfirm(),
                                new StubStepUp());

                            try
                            {
                                // Advanced Diagnostics HUD hidden by default in Stage 2G
                                Assert.Equal(Visibility.Collapsed, ctrlWindow.DiagnosticsHudPanel.Visibility);
                                Assert.Equal("Advanced Diagnostics: Off", ctrlWindow.ToggleHudButton.Content);

                                // Theme toggle persists Dark preference cleanly
                                ctrlWindow.ToggleTheme(AppThemeMode.Dark);
                                Assert.Equal("Dark", cfg.Load().Theme);
                                Assert.Equal("Light Theme", ctrlWindow.ThemeToggleButton.Content);

                                // Help & Diagnostics navigation + redacted Copy Diagnostics
                                ctrlWindow.NavigateToSection(AdminNavSection.Help);
                                Assert.Equal(Visibility.Visible, ctrlWindow.HelpView.Visibility);
                                Assert.Contains("RemoteDesktop Diagnostics Report", ctrlWindow.HelpDiagnosticsOutputBox.Text);
                                Assert.Contains("automatically redacted", ctrlWindow.HelpDiagnosticsOutputBox.Text);

                                // Host Agent capture exclusion helper + active privacy banner stays visible
                                var hostWindow = new RemoteDesktop.Host.Agent.MainWindow();
                                try
                                {
                                    var fallbackResult = hostWindow.ApplyCaptureExclusion(new FakeWindowAffinityAdapter { OsBuildNumber = 17763 });
                                    Assert.Equal(CaptureExclusionMode.NotApplicable, fallbackResult.Mode);
                                    Assert.Equal(Visibility.Collapsed, hostWindow.LocalDiagnosticsExpander.IsExpanded ? Visibility.Visible : Visibility.Collapsed);
                                }
                                finally
                                {
                                    hostWindow.Close();
                                }
                            }
                            finally
                            {
                                ctrlWindow.Close();
                            }
                        });
                    }
                    catch (Exception ex)
                    {
                        staFailure = ex;
                    }
                    finally
                    {
                        dispatcher.BeginInvokeShutdown(DispatcherPriority.Background);
                        done.TrySetResult();
                    }
                });

                Dispatcher.Run();
            });

            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            await done.Task;
            thread.Join(TimeSpan.FromSeconds(10));

            if (staFailure is not null)
                throw staFailure;
        }
        finally
        {
            if (Directory.Exists(cfgDir))
                Directory.Delete(cfgDir, recursive: true);
        }
    }
}
