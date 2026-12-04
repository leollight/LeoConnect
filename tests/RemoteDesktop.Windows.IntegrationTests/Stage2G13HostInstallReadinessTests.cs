using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Threading;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Host.Installer;
using RemoteDesktop.Host.Service.Configuration;
using RemoteDesktop.Security;
using RemoteDesktop.Windows;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

public sealed class Stage2G13HostInstallReadinessTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private sealed class TestLogger : IInstallLogger
    {
        public List<string> Lines { get; } = [];
        public void Info(string message) => Lines.Add($"INFO: {message}");
        public void Warn(string message) => Lines.Add($"WARN: {message}");
        public void Error(string message) => Lines.Add($"ERROR: {message}");
    }

    private sealed class CancelledUacLauncher : IUacElevationLauncher
    {
        public bool Called { get; private set; }
        public int RelaunchElevated(string[] args, string? managementSid, TextWriter stdout, TextWriter stderr)
        {
            Called = true;
            stderr.WriteLine("Administrator approval (UAC) was cancelled by the user. No changes were made to the system.");
            return WindowsUacElevationLauncher.ErrorCancelled;
        }
    }

    private sealed class NonElevatedProbe : IServiceAccessProbe
    {
        public bool IsElevatedAdministrator() => false;
        public bool ServiceExists() => false;
        public bool CanControlServiceWithoutElevation() => false;
        public bool CanUpgradeWithoutElevation(InstallOptions options) => false;
        public string? GetCurrentUserSid() => "S-1-5-21-1001";
        public bool TryValidateInstallPreconditions(InstallOptions options, bool isElevated, out int failureExitCode, out string? failureMessage)
        {
            failureExitCode = 0;
            failureMessage = null;
            return true;
        }
    }

    private sealed class ElevatedFakeProbe : IServiceAccessProbe
    {
        public bool IsElevatedAdministrator() => true;
        public bool ServiceExists() => false;
        public bool CanControlServiceWithoutElevation() => true;
        public bool CanUpgradeWithoutElevation(InstallOptions options) => true;
        public string? GetCurrentUserSid() => "S-1-5-21-1001";
        public bool TryValidateInstallPreconditions(InstallOptions options, bool isElevated, out int failureExitCode, out string? failureMessage)
        {
            failureExitCode = 0;
            failureMessage = null;
            return true;
        }
    }

    private sealed class NeverCalledInstallerActions : IHostInstallerActions
    {
        public bool WasInvoked { get; private set; }
        public Task<int> QueryStatusAsync(IInstallLogger log, CancellationToken ct) { WasInvoked = true; return Task.FromResult(0); }
        public Task<int> StartServiceCommandAsync(IInstallLogger log, CancellationToken ct) { WasInvoked = true; return Task.FromResult(0); }
        public Task<int> StopServiceCommandAsync(IInstallLogger log, CancellationToken ct) { WasInvoked = true; return Task.FromResult(0); }
        public Task<int> RestartServiceCommandAsync(IInstallLogger log, CancellationToken ct) { WasInvoked = true; return Task.FromResult(0); }
        public Task<int> UninstallAsync(bool purgeData, string? installDirectoryOverride, IInstallLogger log, CancellationToken ct) { WasInvoked = true; return Task.FromResult(0); }
        public Task<int> InstallAsync(InstallOptions options, IInstallLogger log, CancellationToken ct) { WasInvoked = true; return Task.FromResult(0); }
    }

    private sealed class IsolatedFakeHostExecutor : IHostSystemExecutor
    {
        private readonly string _programDataDir;
        private string _sddl = ServiceSecurityHelper.DefaultBaseServiceSddl;

        public IsolatedFakeHostExecutor(string programDataDir)
        {
            _programDataDir = programDataDir;
        }

        public bool IsElevated { get; set; } = true;
        public bool ServiceRegistered { get; set; }
        public bool ServiceRunning { get; set; }
        public bool UninstallRegistryPresent { get; set; }
        public bool EventLogSourceEnsured { get; set; }
        public string CurrentServiceAccount { get; set; } = HostInstallationEngine.DefaultServiceAccount;
        public string? StoredTaskXml { get; private set; }
        public bool ScheduledTaskPresent => !string.IsNullOrWhiteSpace(StoredTaskXml);
        public string? LastRegisteredServiceBinaryPath { get; private set; }
        public bool FailOnScCreate { get; set; }
        public bool FailOnScFailure { get; set; }
        public bool FailOnScSdSet { get; set; }
        public bool FailOnSchtasksCreate { get; set; }
        public int FailOnStartAttempt { get; set; }
        public bool FailAgentConsoleLaunch { get; set; }
        public List<string> Commands { get; } = [];
        private int _startAttempts;

        public bool IsElevatedAdministrator() => IsElevated;
        public bool IsRunningAsLocalSystem() => CurrentServiceAccount == HostInstallationEngine.DefaultServiceAccount;
        public bool ServiceExists(string serviceName) => ServiceRegistered;
        public bool CanControlServiceWithoutElevation(string serviceName) => ServiceRegistered;
        public bool HasWriteAccessToDirectory(string directoryPath) => true;
        public string GetProgramDataDirectory() => _programDataDir;
        public string GetUpgradeBackupRootDirectory(bool isElevated) =>
            isElevated ? Path.Combine(_programDataDir, "Backup") : Path.Combine(_programDataDir, "DelegatedBackup");

        public Task<(int ExitCode, string StdOut, string StdErr)> RunProcessAsync(
            string fileName,
            string arguments,
            string workingDirectory,
            IInstallLogger? log,
            CancellationToken ct)
        {
            Commands.Add($"{fileName} {arguments}");

            if (fileName.EndsWith("RemoteDesktop.Host.Service.exe", StringComparison.OrdinalIgnoreCase))
            {
                // Write fake enrolled identity inside isolated ProgramData HostSecrets to simulate enrolment cleanly.
                var secretsDir = Path.Combine(_programDataDir, "HostSecrets");
                Directory.CreateDirectory(secretsDir);
                var cfg = new DeviceConfiguration
                {
                    BackendBaseUrl = "https://controller.example.invalid",
                    DeviceId = Guid.NewGuid(),
                    PublicKeyFingerprint = "TEST-FP-2G13",
                    IdentityFilePath = Path.Combine(secretsDir, "device-identity.dat")
                };
                File.WriteAllText(Path.Combine(secretsDir, "device-config.json"), JsonSerializer.Serialize(cfg, WebJson));
                File.WriteAllBytes(cfg.IdentityFilePath, [1, 2, 3, 4]);
                return Task.FromResult((0, "Enrolment succeeded (simulated)", string.Empty));
            }

            if (fileName.Equals("sc.exe", StringComparison.OrdinalIgnoreCase))
            {
                if (arguments.StartsWith("create ", StringComparison.OrdinalIgnoreCase))
                {
                    if (FailOnScCreate)
                        return Task.FromResult((5, string.Empty, "Simulated sc.exe create failure"));
                    ServiceRegistered = true;
                    UpdateAccountAndBinPath(arguments);
                    return Task.FromResult((0, "CreateService SUCCESS", string.Empty));
                }
                if (arguments.StartsWith("config ", StringComparison.OrdinalIgnoreCase))
                {
                    UpdateAccountAndBinPath(arguments);
                    return Task.FromResult((0, "ChangeServiceConfig SUCCESS", string.Empty));
                }
                if (arguments.StartsWith("description ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, "SUCCESS", string.Empty));
                if (arguments.StartsWith("failure ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((FailOnScFailure ? 5 : 0, string.Empty, FailOnScFailure ? "Simulated failure" : string.Empty));
                if (arguments.StartsWith("failureflag ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, "SUCCESS", string.Empty));
                if (arguments.StartsWith("qfailure ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, "RESET_PERIOD : 86400\nFAILURE_ACTIONS : RESTART -- Delay = 5000\nRESTART -- Delay = 15000\nRESTART -- Delay = 30000", string.Empty));
                if (arguments.StartsWith("qfailureflag ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, "FAILURE_ACTIONS_ON_NONCRASH_FAILURES: 1", string.Empty));
                if (arguments.StartsWith("sdshow ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, _sddl, string.Empty));
                if (arguments.StartsWith("sdset ", StringComparison.OrdinalIgnoreCase))
                {
                    if (FailOnScSdSet)
                        return Task.FromResult((5, string.Empty, "Simulated sdset failure"));
                    var parts = arguments.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length == 3) _sddl = parts[2];
                    return Task.FromResult((0, "SetServiceObjectSecurity SUCCESS", string.Empty));
                }
                if (arguments.StartsWith("qc ", StringComparison.OrdinalIgnoreCase))
                {
                    var binLine = string.IsNullOrWhiteSpace(LastRegisteredServiceBinaryPath)
                        ? string.Empty
                        : $"\n        BINARY_PATH_NAME   : \"{LastRegisteredServiceBinaryPath}\"";
                    return Task.FromResult((0, $"SERVICE_NAME: {HostInstallationEngine.ServiceName}{binLine}\n        SERVICE_START_NAME : {CurrentServiceAccount}", string.Empty));
                }
                if (arguments.StartsWith("delete ", StringComparison.OrdinalIgnoreCase))
                {
                    ServiceRegistered = false;
                    ServiceRunning = false;
                    return Task.FromResult((0, "DeleteService SUCCESS", string.Empty));
                }
            }

            if (fileName.Equals("schtasks.exe", StringComparison.OrdinalIgnoreCase))
            {
                if (arguments.StartsWith("/Create ", StringComparison.OrdinalIgnoreCase))
                {
                    if (FailOnSchtasksCreate)
                        return Task.FromResult((5, string.Empty, "Simulated schtasks create error"));
                    var idx = arguments.IndexOf("/XML \"", StringComparison.OrdinalIgnoreCase);
                    if (idx >= 0)
                    {
                        var s = idx + "/XML \"".Length;
                        var e = arguments.IndexOf('"', s);
                        StoredTaskXml = File.ReadAllText(arguments[s..e]);
                    }
                    return Task.FromResult((0, "SUCCESS", string.Empty));
                }
                if (arguments.Contains("/XML", StringComparison.OrdinalIgnoreCase))
                    return StoredTaskXml is null
                        ? Task.FromResult((1, string.Empty, "ERROR: The system cannot find the file specified."))
                        : Task.FromResult((0, StoredTaskXml, string.Empty));
                if (arguments.StartsWith("/Query ", StringComparison.OrdinalIgnoreCase))
                    return StoredTaskXml is null
                        ? Task.FromResult((1, string.Empty, "ERROR: The system cannot find the file specified."))
                        : Task.FromResult((0, "Ready", string.Empty));
                if (arguments.StartsWith("/Delete ", StringComparison.OrdinalIgnoreCase))
                {
                    StoredTaskXml = null;
                    return Task.FromResult((0, "SUCCESS", string.Empty));
                }
            }

            return Task.FromResult((0, string.Empty, string.Empty));
        }

        private void UpdateAccountAndBinPath(string arguments)
        {
            var binIdx = arguments.IndexOf("binPath= \"", StringComparison.OrdinalIgnoreCase);
            if (binIdx >= 0)
            {
                var start = binIdx + "binPath= \"".Length;
                var end = arguments.IndexOf(".exe", start, StringComparison.OrdinalIgnoreCase);
                if (end > start)
                {
                    var raw = arguments[start..(end + 4)].Replace("\\\"", string.Empty).Trim('"');
                    LastRegisteredServiceBinaryPath = raw;
                }
            }

            var acctIdx = arguments.IndexOf("obj= \"", StringComparison.OrdinalIgnoreCase);
            if (acctIdx >= 0)
            {
                var start = acctIdx + "obj= \"".Length;
                var end = arguments.IndexOf('"', start);
                if (end > start)
                    CurrentServiceAccount = HostInstallationEngine.NormalizeServiceAccount(arguments[start..end]);
            }
        }

        public Task StopServiceIfRunningAsync(string serviceName, IInstallLogger log, CancellationToken ct)
        {
            ServiceRunning = false;
            return Task.CompletedTask;
        }

        public Task StartAndVerifyServiceAsync(string serviceName, IInstallLogger log, CancellationToken ct)
        {
            _startAttempts++;
            if (FailOnStartAttempt > 0 && _startAttempts == FailOnStartAttempt)
                throw new InvalidOperationException("Simulated service start timeout.");
            ServiceRunning = true;
            return Task.CompletedTask;
        }

        public void TerminateRunningProcesses(string processName, IInstallLogger log) { }
        public void WriteUninstallRegistryEntry(string installDir, IInstallLogger log) => UninstallRegistryPresent = true;
        public void RemoveUninstallRegistryEntry(IInstallLogger log) => UninstallRegistryPresent = false;
        public void EnsureEventLogSource(string sourceName, string logName) => EventLogSourceEnsured = true;
        public void EnsureMachineSecretsDirectory(string secretsDir) => Directory.CreateDirectory(secretsDir);
        public void SetMachineOnlyFileAcl(string filePath) { }
        public void CopyDirectoryRecursive(string sourceDir, string targetDir) => HostInstallationEngine.CopyDirectoryRecursive(sourceDir, targetDir);
        public void MoveDirectory(string sourceDir, string destinationDir) => Directory.Move(sourceDir, destinationDir);
        public bool TryLaunchAgentInActiveConsoleSession(string agentExePath, out string diagnosticMessage)
        {
            if (FailAgentConsoleLaunch)
            {
                diagnosticMessage = "Simulated interactive console agent launch failure (no active console user or WTS error).";
                return false;
            }
            diagnosticMessage = "Simulated interactive agent started in console session 1.";
            return true;
        }
    }

    private static string CreateStagedPackage(string rootDir, string versionTag = "1.0.0-stage2g1.3", bool writeManifest = true)
    {
        var pkgDir = Path.Combine(rootDir, "HostPkg");
        var payloadDir = Path.Combine(pkgDir, "Payload");
        Directory.CreateDirectory(payloadDir);

        File.WriteAllText(Path.Combine(pkgDir, "RemoteDesktop.Host.Installer.exe"), $"installer-{versionTag}");
        File.WriteAllText(Path.Combine(payloadDir, "RemoteDesktop.Host.Service.exe"), $"service-{versionTag}");
        File.WriteAllText(Path.Combine(payloadDir, "RemoteDesktop.Host.Agent.exe"), $"agent-{versionTag}");

        if (writeManifest)
        {
            string Sha(string rel)
            {
                using var fs = File.OpenRead(Path.Combine(pkgDir, rel.Replace('/', Path.DirectorySeparatorChar)));
                return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            }
            long Len(string rel) => new FileInfo(Path.Combine(pkgDir, rel.Replace('/', Path.DirectorySeparatorChar))).Length;

            var manifest = new HostPackageManifestDto(
                "RemoteDesktop.Host",
                versionTag,
                "win-x64",
                RequireAuthenticodeSignature: false,
                DateTimeOffset.UtcNow,
                [
                    new HostPackageManifestEntryDto("RemoteDesktop.Host.Installer.exe", Sha("RemoteDesktop.Host.Installer.exe"), Len("RemoteDesktop.Host.Installer.exe")),
                    new HostPackageManifestEntryDto("Payload/RemoteDesktop.Host.Service.exe", Sha("Payload/RemoteDesktop.Host.Service.exe"), Len("Payload/RemoteDesktop.Host.Service.exe")),
                    new HostPackageManifestEntryDto("Payload/RemoteDesktop.Host.Agent.exe", Sha("Payload/RemoteDesktop.Host.Agent.exe"), Len("Payload/RemoteDesktop.Host.Agent.exe"))
                ]);
            File.WriteAllText(Path.Combine(pkgDir, "host-package-manifest.json"), JsonSerializer.Serialize(manifest, WebJson));
        }

        return pkgDir;
    }

    private static async Task RunOnStaAsync(Func<Task> action)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? captured = null;
        var t = new Thread(() =>
        {
            var d = Dispatcher.CurrentDispatcher;
            _ = d.InvokeAsync(async () =>
            {
                try { await action(); }
                catch (Exception ex) { captured = ex; }
                finally
                {
                    d.BeginInvokeShutdown(DispatcherPriority.Background);
                    done.TrySetResult();
                }
            });
            Dispatcher.Run();
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        await done.Task;
        t.Join(TimeSpan.FromSeconds(20));
        if (captured is not null) throw captured;
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public async Task HandoffValidation_RejectsInvalidExpiredAndRevokedHandoffs_InHostWizard()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-hd-{Guid.NewGuid():N}");
        var pkgDir = CreateStagedPackage(tempRoot);
        await using var backend = new IsolatedKestrelBackend(hostPackageDirectory: pkgDir, requireStagedHostBinaries: true);
        await backend.StartAsync();

        try
        {
            using var admin = backend.CreateHttpClient();
            var auth = await (await admin.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("hd-2g13@test.local", "Admin", "AcceptPass#2026!"), WebJson))
                .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson);
            admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth!.AccessToken);

            var revInv = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("REV-PC"), WebJson))
                .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
            (await admin.PostAsync($"/api/invitations/{revInv.Invitation.Id}/revoke", null)).EnsureSuccessStatusCode();

            var validInv = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("VALID-PC"), WebJson))
                .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

            await RunOnStaAsync(async () =>
            {
                using var http = backend.CreateHttpClient();

                // 1. Invalid token
                var invalidPath = Path.Combine(tempRoot, "invalid.rdinvite");
                await File.WriteAllTextAsync(invalidPath, JsonSerializer.Serialize(new HostInvitationHandoffFileDto(
                    Guid.NewGuid(), backend.BaseUrl, "INV_bogus_1234567890", "Org", "Ctrl", "PC",
                    DevicePermission.ViewScreen, false, validInv.Invitation.ExpiresAt, DateTimeOffset.UtcNow, validInv.Invitation.ExpiresAt), WebJson));

                var wInvalid = new HostSetupWizardWindow(invalidPath, pkgDir, http);
                wInvalid.ShowActivated = false; wInvalid.Left = -32000; wInvalid.Show();
                await wInvalid.InitializeOnboardingAsync();
                Assert.False(wInvalid.InstallHostButton.IsEnabled);
                Assert.Equal(Visibility.Visible, wInvalid.MissingHandoffPanel.Visibility);
                wInvalid.Close();

                // 2. Expired handoff
                var expiredPath = Path.Combine(tempRoot, "expired.rdinvite");
                await File.WriteAllTextAsync(expiredPath, JsonSerializer.Serialize(new HostInvitationHandoffFileDto(
                    validInv.Invitation.Id, backend.BaseUrl, validInv.RawToken, "Org", "Ctrl", "PC",
                    DevicePermission.ViewScreen, false, DateTimeOffset.UtcNow.AddMinutes(-2), DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(-2)), WebJson));

                var wExpired = new HostSetupWizardWindow(expiredPath, pkgDir, http);
                wExpired.ShowActivated = false; wExpired.Left = -32000; wExpired.Show();
                await wExpired.InitializeOnboardingAsync();
                Assert.False(wExpired.InstallHostButton.IsEnabled);
                Assert.Contains("expired", wExpired.MissingHandoffMessageText.Text, StringComparison.OrdinalIgnoreCase);
                wExpired.Close();

                // 3. Revoked handoff
                var revokedPath = Path.Combine(tempRoot, "revoked.rdinvite");
                await File.WriteAllTextAsync(revokedPath, JsonSerializer.Serialize(new HostInvitationHandoffFileDto(
                    revInv.Invitation.Id, backend.BaseUrl, revInv.RawToken, "Org", "Ctrl", "PC",
                    DevicePermission.ViewScreen, false, revInv.Invitation.ExpiresAt, DateTimeOffset.UtcNow, revInv.Invitation.ExpiresAt), WebJson));

                var wRevoked = new HostSetupWizardWindow(revokedPath, pkgDir, http);
                wRevoked.ShowActivated = false; wRevoked.Left = -32000; wRevoked.Show();
                await wRevoked.InitializeOnboardingAsync();
                Assert.False(wRevoked.InstallHostButton.IsEnabled);
                Assert.Contains("cancelled", wRevoked.MissingHandoffMessageText.Text, StringComparison.OrdinalIgnoreCase);
                wRevoked.Close();
            });
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public async Task PayloadAndManifest_RejectsMissingPayloadMissingManifestAndHashMismatch()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-pm-{Guid.NewGuid():N}");
        var dataDir = Path.Combine(tempRoot, "ProgramData");
        var installDir = Path.Combine(tempRoot, "Install");
        Directory.CreateDirectory(dataDir);

        try
        {
            // 1. Missing Payload binary rejected by HostInstallationEngine
            var emptyPayloadDir = Path.Combine(tempRoot, "MissingPayload");
            Directory.CreateDirectory(emptyPayloadDir);
            var fakeExec = new IsolatedFakeHostExecutor(dataDir);
            var engine = new HostInstallationEngine(fakeExec);
            var missingExit = await engine.InstallAsync(
                new InstallOptions(installDir, emptyPayloadDir, Path.Combine(tempRoot, "missing.json"), null, null, Silent: true),
                new TestLogger(),
                CancellationToken.None);
            Assert.Equal(2, missingExit);
            Assert.False(Directory.Exists(installDir));

            // 2. HostSetupWizardWindow enforces manifest presence when Payload\ folder exists
            var noManifestPkg = CreateStagedPackage(Path.Combine(tempRoot, "NoManifest"), writeManifest: false);
            var hashMismatchPkg = CreateStagedPackage(Path.Combine(tempRoot, "BadHash"), writeManifest: true);
            await File.WriteAllTextAsync(Path.Combine(hashMismatchPkg, "Payload", "RemoteDesktop.Host.Service.exe"), "TAMPERED-SERVICE-BYTES");

            var validHandoffDto = new HostInvitationHandoffFileDto(
                Guid.NewGuid(), "https://controller.example.invalid", "INV_test_1234567890",
                "Org", "Ctrl", "PC", DevicePermission.ViewScreen, false,
                DateTimeOffset.UtcNow.AddMinutes(30), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(30));

            await RunOnStaAsync(async () =>
            {
                using var http = new HttpClient();

                var h1 = Path.Combine(noManifestPkg, HostInvitationHandoffClient.DefaultHandoffFileName);
                await File.WriteAllTextAsync(h1, JsonSerializer.Serialize(validHandoffDto, WebJson));
                var wNoMan = new HostSetupWizardWindow(h1, noManifestPkg, http);
                wNoMan.ShowActivated = false; wNoMan.Left = -32000; wNoMan.Show();
                await wNoMan.InitializeOnboardingAsync();
                Assert.False(wNoMan.InstallHostButton.IsEnabled);
                Assert.Contains("host-package-manifest.json", wNoMan.MissingHandoffMessageText.Text, StringComparison.OrdinalIgnoreCase);
                wNoMan.Close();

                var h2 = Path.Combine(hashMismatchPkg, HostInvitationHandoffClient.DefaultHandoffFileName);
                await File.WriteAllTextAsync(h2, JsonSerializer.Serialize(validHandoffDto, WebJson));
                var wBadHash = new HostSetupWizardWindow(h2, hashMismatchPkg, http);
                wBadHash.ShowActivated = false; wBadHash.Left = -32000; wBadHash.Show();
                await wBadHash.InitializeOnboardingAsync();
                Assert.False(wBadHash.InstallHostButton.IsEnabled);
                Assert.Contains("SHA-256", wBadHash.MissingHandoffMessageText.Text, StringComparison.OrdinalIgnoreCase);
                wBadHash.Close();
            });
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public async Task ConsentDeclined_And_UacCancelled_MakeZeroSystemChanges_AndPreserveHandoffOnUacCancel()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-uac-{Guid.NewGuid():N}");
        var pkgDir = CreateStagedPackage(tempRoot);
        await using var backend = new IsolatedKestrelBackend(hostPackageDirectory: pkgDir, requireStagedHostBinaries: true);
        await backend.StartAsync();

        try
        {
            using var admin = backend.CreateHttpClient();
            var auth = await (await admin.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("uac-2g13@test.local", "Admin", "AcceptPass#2026!"), WebJson))
                .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson);
            admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth!.AccessToken);

            var decInv = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("DECLINE-2G13"), WebJson))
                .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
            var uacInv = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("UAC-2G13"), WebJson))
                .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

            var neverActions = new NeverCalledInstallerActions();
            var cancelledUac = new CancelledUacLauncher();
            var nonAdminProbe = new NonElevatedProbe();

            var uacHandoffPath = Path.Combine(pkgDir, HostInvitationHandoffClient.DefaultHandoffFileName);

            await RunOnStaAsync(async () =>
            {
                using var http = backend.CreateHttpClient();

                // 1. Consent declined -> Failed, never invokes installer
                var decHandoff = Path.Combine(tempRoot, "dec.rdinvite");
                await File.WriteAllTextAsync(decHandoff, JsonSerializer.Serialize(new HostInvitationHandoffFileDto(
                    decInv.Invitation.Id, backend.BaseUrl, decInv.RawToken, "Org", "Ctrl", "DECLINE-2G13",
                    DevicePermissionBundles.StandardRemoteControl, true, decInv.Invitation.ExpiresAt, DateTimeOffset.UtcNow, decInv.Invitation.ExpiresAt), WebJson));

                var wDec = new HostSetupWizardWindow(decHandoff, pkgDir, http, installerActionsOverride: neverActions, accessProbeOverride: nonAdminProbe);
                wDec.ShowActivated = false; wDec.Left = -32000; wDec.Show();
                await wDec.InitializeOnboardingAsync();
                Assert.False(wDec.InstallHostButton.IsEnabled);
                await wDec.ExecuteDeclineAsync();
                Assert.Equal(1, wDec.ExitCode);
                Assert.False(neverActions.WasInvoked);

                // 2. Consent ticked -> UAC prompt cancelled (1223) -> preserves handoff file, makes zero system changes, reports Failed
                await File.WriteAllTextAsync(uacHandoffPath, JsonSerializer.Serialize(new HostInvitationHandoffFileDto(
                    uacInv.Invitation.Id, backend.BaseUrl, uacInv.RawToken, "Org", "Ctrl", "UAC-2G13",
                    DevicePermissionBundles.StandardRemoteControl, true, uacInv.Invitation.ExpiresAt, DateTimeOffset.UtcNow, uacInv.Invitation.ExpiresAt), WebJson));

                var wUac = new HostSetupWizardWindow(
                    uacHandoffPath,
                    pkgDir,
                    http,
                    installerActionsOverride: neverActions,
                    accessProbeOverride: nonAdminProbe,
                    elevationLauncherOverride: cancelledUac);
                wUac.ShowActivated = false; wUac.Left = -32000; wUac.Show();
                await wUac.InitializeOnboardingAsync();
                wUac.ConsentAgreeCheckBox.IsChecked = true;
                await wUac.ExecuteInstallAsync();

                Assert.True(cancelledUac.Called);
                Assert.False(neverActions.WasInvoked);
                Assert.Equal(WindowsUacElevationLauncher.ErrorCancelled, wUac.ExitCode);
                Assert.Contains("UAC", wUac.ProgressHeadlineText.Text, StringComparison.OrdinalIgnoreCase);
                Assert.True(File.Exists(uacHandoffPath));
                wUac.Close();
            });

            var list = await admin.GetFromJsonAsync<IReadOnlyList<InvitationSummaryDto>>("/api/invitations", WebJson);
            Assert.Equal(InvitationLifecycleState.Failed, Assert.Single(list!, x => x.Id == decInv.Invitation.Id).LifecycleState);
            // UAC cancellation must NOT consume or fail the invitation — it safely returns to AwaitingHostConsent for retry
            Assert.Equal(InvitationLifecycleState.AwaitingHostConsent, Assert.Single(list!, x => x.Id == uacInv.Invitation.Id).LifecycleState);
            var retryResolve = await admin.PostAsJsonAsync("/api/invitations/handoff/verify", new InvitationHandoffVerifyRequestDto(uacInv.RawToken), WebJson);
            Assert.Equal(System.Net.HttpStatusCode.OK, retryResolve.StatusCode);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Theory]
    [Trait("Category", "Stage2G13")]
    [InlineData("sc_create")]
    [InlineData("sc_failure")]
    [InlineData("sc_sdset")]
    [InlineData("svc_start")]
    public async Task FreshInstall_PartialFailures_RollbackServiceTaskRegistryAndDirectoryCleanly(string failureMode)
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-rb-{failureMode}-{Guid.NewGuid():N}");
        var pkgDir = CreateStagedPackage(tempRoot);
        var payloadDir = Path.Combine(pkgDir, "Payload");
        var dataDir = Path.Combine(tempRoot, "ProgramData");
        var installDir = Path.Combine(tempRoot, "HostInstall");
        var unrelatedDir = Path.Combine(tempRoot, "UnrelatedUserData");
        Directory.CreateDirectory(unrelatedDir);
        await File.WriteAllTextAsync(Path.Combine(unrelatedDir, "keep-me.txt"), "do-not-delete");

        var bootstrapPath = Path.Combine(tempRoot, "bootstrap.json");
        await File.WriteAllTextAsync(bootstrapPath, JsonSerializer.Serialize(new EnrolmentBootstrapDto(
            Guid.NewGuid(), "https://controller.example.invalid", "INV_test_rb", "RB-PC", DateTimeOffset.UtcNow.AddMinutes(30)), WebJson));

        var exec = new IsolatedFakeHostExecutor(dataDir)
        {
            FailOnScCreate = failureMode == "sc_create",
            FailOnScFailure = failureMode == "sc_failure",
            FailOnScSdSet = failureMode == "sc_sdset",
            FailOnStartAttempt = failureMode == "svc_start" ? 1 : 0
        };

        try
        {
            var engine = new HostInstallationEngine(exec);
            var logger = new TestLogger();
            var exitCode = await engine.InstallAsync(
                new InstallOptions(installDir, payloadDir, bootstrapPath, null, null, Silent: true),
                logger,
                CancellationToken.None);

            Assert.Equal(1, exitCode);
            Assert.False(exec.ServiceRegistered);
            Assert.False(exec.ServiceRunning);
            Assert.False(exec.ScheduledTaskPresent);
            Assert.False(exec.UninstallRegistryPresent);
            Assert.False(Directory.Exists(installDir));
            Assert.True(File.Exists(Path.Combine(unrelatedDir, "keep-me.txt")));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public async Task AgentStartupFailure_LocalServiceMandatoryTaskRollsBack_LocalSystemFallbackWarnsNonFatally()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-agent-{Guid.NewGuid():N}");
        var pkgDir = CreateStagedPackage(tempRoot);
        var payloadDir = Path.Combine(pkgDir, "Payload");

        var bootstrapPath = Path.Combine(tempRoot, "bootstrap.json");
        await File.WriteAllTextAsync(bootstrapPath, JsonSerializer.Serialize(new EnrolmentBootstrapDto(
            Guid.NewGuid(), "https://controller.example.invalid", "INV_test_ag", "AG-PC", DateTimeOffset.UtcNow.AddMinutes(30)), WebJson));

        try
        {
            // 1. LocalService account requires scheduled task -> schtasks /Create failure triggers full rollback
            var execLs = new IsolatedFakeHostExecutor(Path.Combine(tempRoot, "DataLS")) { FailOnSchtasksCreate = true };
            var installLs = Path.Combine(tempRoot, "InstallLS");
            var codeLs = await new HostInstallationEngine(execLs).InstallAsync(
                new InstallOptions(installLs, payloadDir, bootstrapPath, null, null, Silent: true, ServiceAccount: "LocalService"),
                new TestLogger(),
                CancellationToken.None);
            Assert.Equal(1, codeLs);
            Assert.False(execLs.ServiceRegistered);
            Assert.False(Directory.Exists(installLs));

            // 2. LocalSystem account with optional agent launch failing continues cleanly (Session 0 supervisor will retry)
            var execSys = new IsolatedFakeHostExecutor(Path.Combine(tempRoot, "DataSys"))
            {
                FailOnSchtasksCreate = true,
                FailAgentConsoleLaunch = true
            };
            var installSys = Path.Combine(tempRoot, "InstallSys");
            var logSys = new TestLogger();
            var codeSys = await new HostInstallationEngine(execSys).InstallAsync(
                new InstallOptions(installSys, payloadDir, bootstrapPath, null, null, Silent: true, ServiceAccount: "LocalSystem"),
                logSys,
                CancellationToken.None);
            Assert.Equal(0, codeSys);
            Assert.True(execSys.ServiceRegistered);
            Assert.True(execSys.ServiceRunning);
            Assert.Contains(logSys.Lines, l => l.Contains("WARN:", StringComparison.Ordinal) && l.Contains("LocalSystem", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public async Task UpgradeFailure_RestoresPreviousBinariesServiceAndTaskCleanly()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-upg-{Guid.NewGuid():N}");
        var v1Pkg = CreateStagedPackage(Path.Combine(tempRoot, "v1"), "1.0.0-v1");
        var v2Pkg = CreateStagedPackage(Path.Combine(tempRoot, "v2"), "1.0.0-v2");
        var dataDir = Path.Combine(tempRoot, "ProgramData");
        var installDir = Path.Combine(tempRoot, "HostInstall");
        var bootstrapPath = Path.Combine(tempRoot, "bootstrap.json");
        await File.WriteAllTextAsync(bootstrapPath, JsonSerializer.Serialize(new EnrolmentBootstrapDto(
            Guid.NewGuid(), "https://controller.example.invalid", "INV_test_upg", "UPG-PC", DateTimeOffset.UtcNow.AddMinutes(30)), WebJson));

        var exec = new IsolatedFakeHostExecutor(dataDir);
        var engine = new HostInstallationEngine(exec);
        try
        {
            // Install v1 cleanly
            var installExit = await engine.InstallAsync(
                new InstallOptions(installDir, Path.Combine(v1Pkg, "Payload"), bootstrapPath, null, null, Silent: true),
                new TestLogger(),
                CancellationToken.None);
            Assert.Equal(0, installExit);
            Assert.Equal("service-1.0.0-v1", await File.ReadAllTextAsync(Path.Combine(installDir, "RemoteDesktop.Host.Service.exe")));

            // Fail upgrade to v2 during new service startup (2nd StartAndVerifyServiceAsync call overall)
            exec.FailOnStartAttempt = 2;
            var upgradeExit = await engine.InstallAsync(
                new InstallOptions(installDir, Path.Combine(v2Pkg, "Payload"), null, null, null, Silent: true),
                new TestLogger(),
                CancellationToken.None);
            Assert.Equal(1, upgradeExit);

            // v1 binaries, running service, and scheduled task are restored and backup directory cleaned up
            Assert.Equal("service-1.0.0-v1", await File.ReadAllTextAsync(Path.Combine(installDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("agent-1.0.0-v1", await File.ReadAllTextAsync(Path.Combine(installDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.True(exec.ServiceRegistered);
            Assert.True(exec.ServiceRunning);
            Assert.True(exec.ScheduledTaskPresent);
            var backupDir = Path.Combine(dataDir, "Backup");
            if (Directory.Exists(backupDir))
                Assert.Empty(Directory.EnumerateFileSystemEntries(backupDir));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public async Task Uninstall_PreservesMachineDataControllerIdentityAndUnrelatedDirectories_AndSupportsRepeatedCycles()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-cyc-{Guid.NewGuid():N}");
        var pkgDir = CreateStagedPackage(tempRoot);
        var payloadDir = Path.Combine(pkgDir, "Payload");
        var dataDir = Path.Combine(tempRoot, "ProgramData");
        var installDir = Path.Combine(tempRoot, "HostInstall");
        var controllerIdentityDir = Path.Combine(tempRoot, "ControllerLocalAppData");
        var unrelatedDir = Path.Combine(tempRoot, "UnrelatedFolder");
        Directory.CreateDirectory(controllerIdentityDir);
        Directory.CreateDirectory(unrelatedDir);
        await File.WriteAllTextAsync(Path.Combine(controllerIdentityDir, "controller-config.json"), "{\"deviceId\":\"ctrl-keep\"}");
        await File.WriteAllTextAsync(Path.Combine(unrelatedDir, "notes.txt"), "user-notes");

        var bootstrapPath = Path.Combine(tempRoot, "bootstrap.json");
        await File.WriteAllTextAsync(bootstrapPath, JsonSerializer.Serialize(new EnrolmentBootstrapDto(
            Guid.NewGuid(), "https://controller.example.invalid", "INV_test_cyc", "CYC-PC", DateTimeOffset.UtcNow.AddMinutes(30)), WebJson));

        var exec = new IsolatedFakeHostExecutor(dataDir);
        var engine = new HostInstallationEngine(exec);
        try
        {
            // Cycle 1: Install -> Standard Uninstall (must preserve HostSecrets + Controller identity)
            Assert.Equal(0, await engine.InstallAsync(new InstallOptions(installDir, payloadDir, bootstrapPath, null, null, Silent: true), new TestLogger(), CancellationToken.None));
            Assert.Equal(0, await engine.UninstallAsync(purgeData: false, installDir, new TestLogger(), CancellationToken.None));
            Assert.False(exec.ServiceRegistered);
            Assert.False(exec.ScheduledTaskPresent);
            Assert.False(exec.UninstallRegistryPresent);
            Assert.False(Directory.Exists(installDir));
            Assert.True(File.Exists(Path.Combine(dataDir, "HostSecrets", "device-config.json")));
            Assert.True(File.Exists(Path.Combine(controllerIdentityDir, "controller-config.json")));

            // Guard check: Uninstalling pointing to unrelated directory must NOT delete unrelated files
            exec.ServiceRegistered = false;
            var unrelatedLogger = new TestLogger();
            Assert.Equal(0, await engine.UninstallAsync(purgeData: false, unrelatedDir, unrelatedLogger, CancellationToken.None));
            Assert.True(File.Exists(Path.Combine(unrelatedDir, "notes.txt")));

            // Cycle 2: Reinstall using preserved identity -> Purge Uninstall -> Fresh Install
            Assert.Equal(0, await engine.InstallAsync(new InstallOptions(installDir, payloadDir, null, null, null, Silent: true), new TestLogger(), CancellationToken.None));
            Assert.True(exec.ServiceRunning);
            Assert.Equal(0, await engine.UninstallAsync(purgeData: true, installDir, new TestLogger(), CancellationToken.None));
            Assert.False(Directory.Exists(dataDir));
            Assert.True(File.Exists(Path.Combine(controllerIdentityDir, "controller-config.json")));

            Assert.Equal(0, await engine.InstallAsync(new InstallOptions(installDir, payloadDir, bootstrapPath, null, null, Silent: true), new TestLogger(), CancellationToken.None));
            Assert.True(exec.ServiceRegistered);
            Assert.True(exec.ServiceRunning);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public async Task InstallerLoggingAndAudit_RedactsInvitationTokensDownloadTokensAndServicePasswords()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-red-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var payloadDir = Path.Combine(tempRoot, "Payload");
        Directory.CreateDirectory(payloadDir);
        File.WriteAllText(Path.Combine(payloadDir, "RemoteDesktop.Host.Service.exe"), "svc");
        File.WriteAllText(Path.Combine(payloadDir, "RemoteDesktop.Host.Agent.exe"), "ag");

        const string secretInv = "INV_superSecretInvitationTokenValue123456";
        const string secretDlt = "DLT_nonce123456.cipherPayload987654.tagValue";
        const string secretPwd = "UltraSecretSvcPassword#99";

        var sanitizedArgs = InstallerCli.SanitizeArgsForLogging(
        [
            "--server", "https://controller.example.invalid",
            "--token", secretInv,
            "--service-password", secretPwd,
            "--silent"
        ]);
        Assert.DoesNotContain(secretInv, sanitizedArgs);
        Assert.DoesNotContain(secretPwd, sanitizedArgs);
        Assert.Contains("<redacted>", sanitizedArgs);

        var stdout = new StringWriter();
        var stderr = new StringWriter();
        try
        {
            var fakeActions = new NeverCalledInstallerActions();
            var exit = await InstallerCli.RunAsync(
                ["--install-dir", Path.Combine(tempRoot, "Inst"), "--payload-dir", payloadDir, "--server", "https://controller.example.invalid", "--token", secretInv, "--service-password", secretPwd],
                actions: fakeActions,
                accessProbe: new ElevatedFakeProbe(),
                elevationLauncher: null,
                stdout: stdout,
                stderr: stderr);

            Assert.Equal(0, exit);
            var outText = stdout.ToString() + stderr.ToString();
            Assert.Contains("<redacted>", outText);
            Assert.DoesNotContain(secretInv, outText);
            Assert.DoesNotContain(secretPwd, outText);

            var mixedRedacted = AuditSecretRedactor.Sanitize($"url=https://h/invite/{secretInv} tok={secretDlt}");
            Assert.DoesNotContain(secretInv, mixedRedacted);
            Assert.DoesNotContain(secretDlt, mixedRedacted);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public void HostPackageVerifier_RejectsTraversalAbsoluteUncPrefixCollisionAndDuplicatePaths()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g13-path-{Guid.NewGuid():N}");
        var pkgDir = Path.Combine(tempRoot, "HostPkg");
        var siblingDir = Path.Combine(tempRoot, "HostPkgEvil");
        Directory.CreateDirectory(pkgDir);
        Directory.CreateDirectory(siblingDir);

        try
        {
            var payloadExe = Path.Combine(pkgDir, "RemoteDesktop.Host.Installer.exe");
            File.WriteAllText(payloadExe, "clean-installer");
            var evilExe = Path.Combine(siblingDir, "evil.exe");
            File.WriteAllText(evilExe, "evil-binary");

            static string Sha(string path) =>
                Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

            var unsafePaths = new[]
            {
                "../HostPkgEvil/evil.exe",
                @"..\HostPkgEvil\evil.exe",
                @"Payload\..\..\evil.exe",
                @"C:\Windows\System32\cmd.exe",
                @"\Windows\System32\cmd.exe",
                @"C:RemoteDesktop.Host.Installer.exe",
                @"RemoteDesktop.Host.Installer.exe:ads",
                @"\\server\share\evil.exe",
                "//server/share/evil.exe",
                @"\\?\C:\Temp\evil.exe",
                "./RemoteDesktop.Host.Installer.exe"
            };

            foreach (var badPath in unsafePaths)
            {
                var manifest = new HostPackageManifestDto(
                    "RemoteDesktop.Host",
                    "1.0.0-stage2g1.3.1",
                    "win-x64",
                    RequireAuthenticodeSignature: false,
                    DateTimeOffset.UtcNow,
                    [new HostPackageManifestEntryDto(badPath, Sha(evilExe), new FileInfo(evilExe).Length)]);
                File.WriteAllText(Path.Combine(pkgDir, "host-package-manifest.json"), JsonSerializer.Serialize(manifest, WebJson));

                var result = HostPackageVerifier.VerifyPackageDirectory(pkgDir, requireManifest: true);
                Assert.False(result.IsValid, $"Expected unsafe manifest path '{badPath}' to fail.");
            }

            // Duplicate / ambiguous case + slash entries must also fail closed
            var dupManifest = new HostPackageManifestDto(
                "RemoteDesktop.Host",
                "1.0.0-stage2g1.3.1",
                "win-x64",
                RequireAuthenticodeSignature: false,
                DateTimeOffset.UtcNow,
                [
                    new HostPackageManifestEntryDto("RemoteDesktop.Host.Installer.exe", Sha(payloadExe), new FileInfo(payloadExe).Length),
                    new HostPackageManifestEntryDto("remotedesktop.host.installer.exe", Sha(payloadExe), new FileInfo(payloadExe).Length)
                ]);
            File.WriteAllText(Path.Combine(pkgDir, "host-package-manifest.json"), JsonSerializer.Serialize(dupManifest, WebJson));

            var dupResult = HostPackageVerifier.VerifyPackageDirectory(pkgDir, requireManifest: true);
            Assert.False(dupResult.IsValid);
            Assert.Contains("duplicate", dupResult.PlainEnglishError, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G13")]
    public async Task PreflightScript_PowerShell51SecuritySuite_PassesAllFailClosedAndContainmentChecks()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? scriptPath = null;
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "scripts", "Test-HostInstallPreflight.ps1");
            if (File.Exists(candidate))
            {
                scriptPath = candidate;
                break;
            }
            dir = dir.Parent;
        }

        Assert.False(string.IsNullOrWhiteSpace(scriptPath), "Could not locate scripts/Test-HostInstallPreflight.ps1 from test base directory.");

        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -ExecutionPolicy Bypass -File \"{scriptPath}\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var proc = System.Diagnostics.Process.Start(psi)!;
        var stdout = await proc.StandardOutput.ReadToEndAsync();
        var stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        Assert.True(proc.ExitCode == 0, $"PowerShell preflight security suite failed (exit={proc.ExitCode}).\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
        Assert.DoesNotContain("[FAIL]", stdout, StringComparison.OrdinalIgnoreCase);
    }
}
