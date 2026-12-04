using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Threading;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Controller;
using RemoteDesktop.Controller.Dialogs;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;
using RemoteDesktop.Host.Installer;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class Stage2G16UiAndHostHandoffTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private sealed class RecordingClipboard : IClipboardService
    {
        public string? LastText { get; private set; }
        public void SetText(string text) => LastText = text;
    }

    private sealed class ScriptedConfirmation : IConfirmationService
    {
        public bool NextAnswer { get; set; }
        public List<(string Title, string Message, bool Destructive)> Prompts { get; } = new();

        public bool Confirm(string title, string message, bool isDestructive = false)
        {
            Prompts.Add((title, message, isDestructive));
            return NextAnswer;
        }
    }

    private sealed class StubStepUp : IStepUpAuthPrompt
    {
        public Task<StepUpPromptResult> PromptAsync(string actionTitle, string actionDetail, bool mfaEnabled) =>
            Task.FromResult(new StepUpPromptResult(true, "AdminUi2G16#2026!"));
    }

    private static string CreateStubHostPackageDir(string rootDir)
    {
        var dir = Path.Combine(rootDir, "HostInstaller");
        var payload = Path.Combine(dir, "Payload");
        Directory.CreateDirectory(payload);

        File.WriteAllText(Path.Combine(dir, "RemoteDesktop.Host.Installer.exe"), "stub-installer-2g16");
        File.WriteAllText(Path.Combine(payload, "RemoteDesktop.Host.Service.exe"), "stub-service-2g16");
        File.WriteAllText(Path.Combine(payload, "RemoteDesktop.Host.Agent.exe"), "stub-agent-2g16");

        string Sha(string rel)
        {
            using var fs = File.OpenRead(Path.Combine(dir, rel.Replace('/', Path.DirectorySeparatorChar)));
            return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }
        long Len(string rel) => new FileInfo(Path.Combine(dir, rel.Replace('/', Path.DirectorySeparatorChar))).Length;

        var manifest = new HostPackageManifestDto(
            "RemoteDesktop.Host",
            "1.0.0-stage2g1.5",
            "win-x64",
            RequireAuthenticodeSignature: false,
            DateTimeOffset.UtcNow,
            [
                new HostPackageManifestEntryDto("RemoteDesktop.Host.Installer.exe", Sha("RemoteDesktop.Host.Installer.exe"), Len("RemoteDesktop.Host.Installer.exe")),
                new HostPackageManifestEntryDto("Payload/RemoteDesktop.Host.Service.exe", Sha("Payload/RemoteDesktop.Host.Service.exe"), Len("Payload/RemoteDesktop.Host.Service.exe")),
                new HostPackageManifestEntryDto("Payload/RemoteDesktop.Host.Agent.exe", Sha("Payload/RemoteDesktop.Host.Agent.exe"), Len("Payload/RemoteDesktop.Host.Agent.exe"))
            ],
            IsDevelopmentUnsigned: true);
        File.WriteAllText(Path.Combine(dir, "host-package-manifest.json"), JsonSerializer.Serialize(manifest, WebJson));
        return dir;
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public void UserFriendlyErrorMapper_MapsStructuredAuthErrorCodes_WithoutReferencingRemovedTwoFactorCode()
    {
        var badCreds = UserFriendlyErrorMapper.ToFriendlyMessage(new AuthApiException("raw", 401, "invalid_credentials"));
        Assert.Contains("couldn't sign you in", badCreds, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("authenticator", badCreds, StringComparison.OrdinalIgnoreCase);

        var badPass = UserFriendlyErrorMapper.ToFriendlyMessage(new AuthApiException("raw", 401, "incorrect_password"));
        Assert.Contains("Incorrect password", badPass, StringComparison.OrdinalIgnoreCase);

        var unverified = UserFriendlyErrorMapper.ToFriendlyMessage(new AuthApiException("raw", 403, "email_not_verified", true, "u@example.com"));
        Assert.Contains("verify your email", unverified, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Resend Verification Email", unverified, StringComparison.OrdinalIgnoreCase);

        var locked = UserFriendlyErrorMapper.ToFriendlyMessage(new AuthApiException("raw", 429, "account_locked"));
        Assert.Contains("temporarily locked", locked, StringComparison.OrdinalIgnoreCase);

        var disabled = UserFriendlyErrorMapper.ToFriendlyMessage(new AuthApiException("raw", 403, "account_disabled"));
        Assert.Contains("disabled", disabled, StringComparison.OrdinalIgnoreCase);

        var expired = UserFriendlyErrorMapper.ToFriendlyMessage(new AuthApiException("raw", 401, "session_expired"));
        Assert.Contains("session has expired", expired, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public async Task ControllerUi_RemovesTopBarSignOutAndTwoFactor_AddsForgotPassword_AndEnforcesSettingsSignOutConfirmation()
    {
        const string adminPass = "AdminUi2G16#2026!";
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: true);
        await backend.StartAsync();

        using (var http = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) })
        {
            var setupRes = await http.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("ui-admin@example.com", "UI Admin", adminPass), WebJson);
            setupRes.EnsureSuccessStatusCode();
        }

        var cfgStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var cfgDir);
        try
        {
            await RunOnStaAsync(async () =>
            {
                var client = new SessionClient(cfgStore);
                var clipboard = new RecordingClipboard();
                var confirm = new ScriptedConfirmation { NextAnswer = false };
                var stepUp = new StubStepUp();

                var win = new MainWindow(client, cfgStore, clipboard, confirm, stepUp);
                try
                {
                    // 1. Verify 2FA input & prominent top-bar Sign Out button are completely removed
                    Assert.Null(win.FindName("MfaCodeBox"));
                    Assert.Null(win.FindName("SignOutButton"));

                    // 2. Verify Forgot password? button exists in sign-in strip & Sign Out exists in Settings -> Account & Security
                    Assert.NotNull(win.FindName("ForgotPasswordButton"));
                    Assert.NotNull(win.FindName("AccountSecurityCard"));
                    Assert.NotNull(win.FindName("SettingsSignOutButton"));
                    Assert.NotNull(win.FindName("ResendVerificationBannerButton"));

                    // 3. Verify FirstRunWizardWindow and StepUpAuthDialog also omit 2FA fields & include Forgot password?
                    var wizard = new FirstRunWizardWindow(cfgStore, client);
                    Assert.Null(wizard.FindName("WizardMfaBox"));
                    Assert.Null(wizard.FindName("SignInMfaPanel"));
                    Assert.NotNull(wizard.FindName("WizardForgotPasswordButton"));
                    Assert.NotNull(wizard.FindName("WizardResendVerificationButton"));
                    wizard.Close();

                    var stepUpDlg = new StepUpAuthDialog("Confirm", "Detail", mfaEnabled: true);
                    Assert.Null(stepUpDlg.FindName("StepUpMfaBox"));
                    Assert.Null(stepUpDlg.FindName("MfaPanel"));
                    stepUpDlg.Close();

                    // 4. Sign in without 2FA and navigate to Settings
                    await win.SignInProgrammaticallyAsync(backend.BaseUrl, "ui-admin@example.com", adminPass);
                    Assert.True(client.IsSignedIn);
                    var activeToken = client.AccessToken!;
                    win.NavigateToSection(AdminNavSection.Settings);
                    Assert.Equal(Visibility.Visible, win.SettingsView.Visibility);
                    Assert.True(win.SettingsSignOutButton.IsEnabled);

                    // 5. Clicking Sign Out + Cancel -> confirmation prompt shown, session & current screen preserved!
                    confirm.NextAnswer = false;
                    var cancelledResult = await win.RequestSignOutWithConfirmationAsync();
                    Assert.False(cancelledResult);
                    Assert.Single(confirm.Prompts);
                    Assert.Contains("Sign Out", confirm.Prompts[0].Title, StringComparison.OrdinalIgnoreCase);
                    Assert.True(client.IsSignedIn);
                    Assert.Equal(Visibility.Visible, win.SettingsView.Visibility);

                    // Token is still valid on backend after Cancel
                    using (var probe = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) })
                    {
                        probe.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", activeToken);
                        Assert.Equal(HttpStatusCode.OK, (await probe.GetAsync("/api/config/runtime")).StatusCode);
                    }

                    // 6. Clicking Sign Out + Confirm -> revokes server session, clears local auth state, navigates away from Settings
                    confirm.NextAnswer = true;
                    var confirmedResult = await win.RequestSignOutWithConfirmationAsync();
                    Assert.True(confirmedResult);
                    Assert.Equal(2, confirm.Prompts.Count);
                    Assert.False(client.IsSignedIn);
                    Assert.False(win.SettingsSignOutButton.IsEnabled);

                    // Server revoked the JWT immediately
                    using (var probeAfter = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) })
                    {
                        probeAfter.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", activeToken);
                        Assert.Equal(HttpStatusCode.Unauthorized, (await probeAfter.GetAsync("/api/config/runtime")).StatusCode);
                    }
                }
                finally
                {
                    win.Close();
                }
            }).WaitAsync(TimeSpan.FromSeconds(30));
        }
        finally
        {
            try { Directory.Delete(cfgDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public async Task HostInstallerHandoff_SupportsBundledZip_MissingHandoffLinkFallback_AndRejectsInvalidExpiredTamperedInvitations()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g16-host-{Guid.NewGuid():N}");
        var stagedDir = CreateStubHostPackageDir(tempRoot);
        var extractedZipDir = Path.Combine(tempRoot, "ExtractedFromControllerZip");
        var rawHostOnlyDir = Path.Combine(tempRoot, "RawHostOnlyNoRdinvite");
        Directory.CreateDirectory(extractedZipDir);
        Directory.CreateDirectory(rawHostOnlyDir);

        try
        {
            await using var backend = new IsolatedKestrelBackend(
                relayOnly: false,
                turnConfigured: true,
                hostPackageDirectory: stagedDir,
                requireStagedHostBinaries: true);
            await backend.StartAsync();

            using var admin = backend.CreateHttpClient();
            var setupRes = await admin.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("host-admin@example.com", "Host Admin", "HostAdmin#2026!"), WebJson);
            var adminAuth = (await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
            admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth.AccessToken);

            // 1. Controller creates invitation and downloads ready-to-send RemoteDesktop-Host-Setup.zip
            var invRes = await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
                TargetDeviceName: "FRIEND-LAPTOP",
                ExpiresInMinutes: 60,
                AutoApprove: true,
                EnableUnattended: true,
                GrantedPermissions: DevicePermissionBundles.StandardRemoteControl), WebJson);
            invRes.EnsureSuccessStatusCode();
            var inv = (await invRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

            var zipRes = await admin.PostAsJsonAsync($"/api/invitations/{inv.Invitation.Id}/package-zip", new DownloadInvitationPackageRequestDto(inv.RawToken), WebJson);
            zipRes.EnsureSuccessStatusCode();
            var zipPath = Path.Combine(tempRoot, "RemoteDesktop-Host-Setup.zip");
            await File.WriteAllBytesAsync(zipPath, await zipRes.Content.ReadAsByteArrayAsync());
            ZipFile.ExtractToDirectory(zipPath, extractedZipDir);

            Assert.True(File.Exists(Path.Combine(extractedZipDir, "host-invitation.rdinvite")));
            Assert.True(File.Exists(Path.Combine(extractedZipDir, "host-package-manifest.json")));

            // Copy ONLY raw Host binaries (no host-invitation.rdinvite) into rawHostOnlyDir to simulate sending raw Host/ folder
            foreach (var srcFile in Directory.EnumerateFiles(stagedDir, "*", SearchOption.AllDirectories))
            {
                var rel = Path.GetRelativePath(stagedDir, srcFile);
                var dst = Path.Combine(rawHostOnlyDir, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(dst)!);
                File.Copy(srcFile, dst, overwrite: true);
            }
            Assert.False(File.Exists(Path.Combine(rawHostOnlyDir, "host-invitation.rdinvite")));

            // 2. Auto-discovered .rdinvite inside extracted RemoteDesktop-Host-Setup.zip verifies cleanly -> ConsentPanel visible
            using var anonHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            await RunOnStaAsync(async () =>
            {
                var bundledWin = new HostSetupWizardWindow(
                    handoffFilePath: null,
                    packageRootDirectory: extractedZipDir,
                    httpClient: anonHttp,
                    requireManifestOverride: true);
                try
                {
                    await bundledWin.InitializeOnboardingAsync();
                    Assert.Equal(Visibility.Visible, bundledWin.ConsentPanel.Visibility);
                    Assert.Equal(Visibility.Collapsed, bundledWin.MissingHandoffPanel.Visibility);
                    Assert.True(bundledWin.ConsentController.IsHandoffVerified);
                }
                finally
                {
                    bundledWin.Close();
                }

                // 3. Missing host-invitation.rdinvite in raw Host/ folder -> shows clean recovery buttons (no raw technical boxes)
                var rawWin = new HostSetupWizardWindow(
                    handoffFilePath: null,
                    packageRootDirectory: rawHostOnlyDir,
                    httpClient: anonHttp,
                    requireManifestOverride: true);
                try
                {
                    await rawWin.InitializeOnboardingAsync();
                    Assert.Equal(Visibility.Visible, rawWin.MissingHandoffPanel.Visibility);
                    Assert.Equal(Visibility.Visible, rawWin.HandoffRecoveryActionsPanel.Visibility);
                    Assert.Null(rawWin.FindName("ServerUrlBox"));
                    Assert.Null(rawWin.FindName("TokenBox"));

                    // Invalid link rejected cleanly
                    await rawWin.LoadInvitationFromUrlAsync($"{backend.BaseUrl}/invite/INV_bogus_invalid_token_12345");
                    Assert.Equal(Visibility.Collapsed, rawWin.ConsentPanel.Visibility);
                    Assert.Equal(Visibility.Visible, rawWin.MissingHandoffPanel.Visibility);

                    // Non-HTTPS external link rejected cleanly
                    Assert.False(HostInvitationHandoffClient.TryParseInvitationUrl(
                        "http://132.145.31.227/invite/INV_plaintext_not_allowed_12345",
                        allowLoopbackHttp: true,
                        out _,
                        out _,
                        out var httpErr));
                    Assert.Contains("HTTPS", httpErr, StringComparison.OrdinalIgnoreCase);

                    // Valid invitation link verifies with server & transitions directly to ConsentPanel!
                    await rawWin.LoadInvitationFromUrlAsync(inv.InvitationUrl);
                    Assert.Equal(Visibility.Visible, rawWin.ConsentPanel.Visibility);
                    Assert.Equal(Visibility.Collapsed, rawWin.MissingHandoffPanel.Visibility);
                    Assert.True(rawWin.ConsentController.IsHandoffVerified);
                }
                finally
                {
                    rawWin.Close();
                }
            }).WaitAsync(TimeSpan.FromSeconds(30));

            // 4. Tampered executable in rawHostOnlyDir fails SHA-256 verification even with a valid invitation URL!
            File.WriteAllText(Path.Combine(rawHostOnlyDir, "Payload", "RemoteDesktop.Host.Service.exe"), "tampered-payload");
            var tamperedRes = await HostInvitationHandoffClient.VerifyFromInvitationUrlAsync(
                inv.InvitationUrl,
                rawHostOnlyDir,
                anonHttp,
                allowLoopbackHttp: true,
                requireManifest: true);
            Assert.False(tamperedRes.IsValid);
            Assert.Contains("SHA-256", tamperedRes.PlainEnglishError, StringComparison.OrdinalIgnoreCase);

            // 5. Revoked invitation link is rejected cleanly
            (await admin.PostAsync($"/api/invitations/{inv.Invitation.Id}/revoke", null)).EnsureSuccessStatusCode();
            var revokedRes = await HostInvitationHandoffClient.VerifyFromInvitationUrlAsync(
                inv.InvitationUrl,
                extractedZipDir,
                anonHttp,
                allowLoopbackHttp: true,
                requireManifest: true);
            Assert.False(revokedRes.IsValid);
            Assert.Contains("403", revokedRes.PlainEnglishError, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    private static Task RunOnStaAsync(Func<Task> body)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));
            _ = ExecuteAsync();

            async Task ExecuteAsync()
            {
                try
                {
                    await body();
                    tcs.TrySetResult();
                }
                catch (Exception ex)
                {
                    tcs.TrySetException(ex);
                }
                finally
                {
                    dispatcher.BeginInvokeShutdown(DispatcherPriority.Background);
                }
            }

            Dispatcher.Run();
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        return tcs.Task;
    }
}
