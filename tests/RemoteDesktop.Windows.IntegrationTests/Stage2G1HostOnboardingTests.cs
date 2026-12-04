using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Threading;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;
using RemoteDesktop.Host.Installer;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

public sealed class Stage2G1HostOnboardingTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private sealed class FakeAuthenticodeVerifier : IAuthenticodeVerifier
    {
        private readonly AuthenticodeVerificationResult _result;
        public FakeAuthenticodeVerifier(AuthenticodeVerificationResult result) => _result = result;
        public AuthenticodeVerificationResult VerifyFile(string filePath) => _result;
    }

    private sealed class RecordingClipboard : IClipboardService
    {
        public string? LastText { get; private set; }
        public void SetText(string text) => LastText = text;
    }

    private sealed class AlwaysConfirm : IConfirmationService
    {
        public bool Confirm(string title, string message, bool isDestructive = false) => true;
    }

    private sealed class StubStepUp : IStepUpAuthPrompt
    {
        public Task<StepUpPromptResult> PromptAsync(string actionTitle, string actionDetail, bool mfaEnabled) =>
            Task.FromResult(new StepUpPromptResult(true, "pass"));
    }

    [Fact]
    [Trait("Category", "Stage2G1")]
    public void HostPackageVerifier_RejectsMissingTamperedAndUnsignedExecutables()
    {
        var root = Path.Combine(Path.GetTempPath(), $"rd-2g1-pkg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        try
        {
            // Missing manifest when required
            var missing = HostPackageVerifier.VerifyPackageDirectory(root, requireManifest: true);
            Assert.False(missing.IsValid);

            var exePath = Path.Combine(root, "RemoteDesktop.Host.Installer.exe");
            File.WriteAllText(exePath, "clean-exe");
            var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(exePath))).ToLowerInvariant();
            var manifest = new HostPackageManifestDto(
                "RemoteDesktop.Host",
                "1.0.0-stage2g1",
                "win-x64",
                RequireAuthenticodeSignature: true,
                DateTimeOffset.UtcNow,
                [new HostPackageManifestEntryDto("RemoteDesktop.Host.Installer.exe", sha, new FileInfo(exePath).Length)]);
            File.WriteAllText(Path.Combine(root, "host-package-manifest.json"), JsonSerializer.Serialize(manifest, WebJson));

            // Unsigned signature fails when RequireAuthenticodeSignature = true
            var unsignedRes = HostPackageVerifier.VerifyPackageDirectory(
                root,
                new FakeAuthenticodeVerifier(new AuthenticodeVerificationResult(false, null, "Unsigned binary")));
            Assert.False(unsignedRes.IsValid);
            Assert.Contains("signature", unsignedRes.PlainEnglishError, StringComparison.OrdinalIgnoreCase);

            // Signed valid signature passes cleanly
            var signedRes = HostPackageVerifier.VerifyPackageDirectory(
                root,
                new FakeAuthenticodeVerifier(new AuthenticodeVerificationResult(true, "CN=RemoteDesktop", "Signed")));
            Assert.True(signedRes.IsValid);

            // Tampered EXE fails SHA-256 verification even with valid signature mock
            File.WriteAllText(exePath, "tampered-exe");
            var tamperedRes = HostPackageVerifier.VerifyPackageDirectory(
                root,
                new FakeAuthenticodeVerifier(new AuthenticodeVerificationResult(true, "CN=RemoteDesktop", "Signed")));
            Assert.False(tamperedRes.IsValid);
            Assert.Contains("SHA-256", tamperedRes.PlainEnglishError, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G1")]
    public async Task HostConsentController_And_SetupWizard_EnforceExplicitConsentWithZeroTechnicalFields()
    {
        var reported = new List<(InvitationLifecycleState State, string? Reason)>();
        var consent = new HostConsentDecisionController((st, reason, _) =>
        {
            reported.Add((st, reason));
            return Task.CompletedTask;
        });

        // Checkbox unchecked by default -> cannot proceed
        Assert.False(consent.IsAgreementChecked);
        Assert.False(consent.CanProceedToInstall);

        consent.IsHandoffVerified = true;
        Assert.False(consent.CanProceedToInstall);

        // Consent refusal does zero system changes and reports Failed
        var declineMsg = await consent.DeclineConsentAsync();
        Assert.Contains("No changes", declineMsg, StringComparison.OrdinalIgnoreCase);
        Assert.False(consent.SystemChangesPerformed);
        Assert.Contains(reported, r => r.State == InvitationLifecycleState.Failed && (r.Reason?.Contains("declined", StringComparison.OrdinalIgnoreCase) ?? false));

        // Cancellation reports Failed cleanly
        var cancelMsg = await consent.CancelInstallationAsync();
        Assert.Contains("cancelled", cancelMsg, StringComparison.OrdinalIgnoreCase);
        Assert.False(consent.SystemChangesPerformed);

        // Verify WPF HostSetupWizardWindow has no technical inputs and gates Install button behind unchecked checkbox
        var staDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? staErr = null;
        var thread = new Thread(() =>
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            _ = dispatcher.InvokeAsync(() =>
            {
                try
                {
                    var win = new HostSetupWizardWindow();
                    try
                    {
                        Assert.False(win.ConsentAgreeCheckBox.IsChecked ?? false);
                        Assert.False(win.InstallHostButton.IsEnabled);
                        Assert.Null(win.FindName("ServerUrlBox"));
                        Assert.Null(win.FindName("TokenBox"));
                        Assert.Null(win.FindName("BootstrapPathBox"));
                        Assert.Null(win.FindName("InviteLinkInputBox"));
                    }
                    finally
                    {
                        win.Close();
                    }
                }
                catch (Exception ex)
                {
                    staErr = ex;
                }
                finally
                {
                    dispatcher.BeginInvokeShutdown(DispatcherPriority.Background);
                    staDone.TrySetResult();
                }
            });
            Dispatcher.Run();
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        await staDone.Task;
        thread.Join(TimeSpan.FromSeconds(10));
        if (staErr is not null) throw staErr;
    }

    [Fact]
    [Trait("Category", "Stage2G1")]
    public async Task ControllerAndHostOnboarding_TracksLiveInvitationLifecycleEndToEnd()
    {
        const string adminPass = "Admin2G1Pass#2026!";
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: true);
        await backend.StartAsync();

        using (var http = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) })
        {
            var setupRes = await http.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("onboard@remotedesktop.local", "Onboard Admin", adminPass), WebJson);
            setupRes.EnsureSuccessStatusCode();
        }

        var cfg = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var cfgDir);
        var pkgRoot = Path.Combine(Path.GetTempPath(), $"rd-2g1-e2e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(pkgRoot);
        try
        {
            await using var client = new SessionClient(cfg);
            var clipboard = new RecordingClipboard();
            var vm = new ControllerAdminViewModel(client, clipboard, new AlwaysConfirm(), new StubStepUp());

            await client.SignInAsync(backend.BaseUrl, "onboard@remotedesktop.local", adminPass);
            vm.NotifyAuthChanged();
            await vm.RefreshAllAsync();

            // 1. Controller generates single-link invitation (no separate code required by Host)
            var created = await vm.CreateInvitationAsync(
                "MUM-LAPTOP",
                DevicePermissionBundles.ViewAndAudio,
                expiresInMinutes: 60,
                enableUnattended: true,
                autoApprove: false);

            var copiedStatus = vm.CopyLatestInvitationLink();
            Assert.NotNull(clipboard.LastText);
            Assert.StartsWith($"{backend.BaseUrl}/invite/", clipboard.LastText!);
            Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(copiedStatus));

            // Allow best-effort MarkDelivered to settle and verify Delivered
            await Task.Delay(150);
            await vm.RefreshAllAsync();
            var item1 = Assert.Single(vm.FilteredInvitations, x => x.Id == created.Id);
            Assert.Equal(InvitationLifecycleState.Delivered, item1.LifecycleState);

            // 2. Host opens URL -> downloads package -> verifies handoff without entering server/token
            using var anon = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) };
            var landingHtml = await anon.GetStringAsync(clipboard.LastText!);
            var dlMatch = Regex.Match(landingHtml, @"name=""downloadToken""\s+value=""([^""]+)""");
            Assert.True(dlMatch.Success);
            var dlToken = System.Net.WebUtility.HtmlDecode(dlMatch.Groups[1].Value);

            var dlRes = await anon.PostAsync("/api/invitations/download", new FormUrlEncodedContent(
            [
                new KeyValuePair<string, string>("downloadToken", dlToken),
                new KeyValuePair<string, string>("format", "zip")
            ]));
            dlRes.EnsureSuccessStatusCode();

            var handoffPath = Path.Combine(pkgRoot, HostInvitationHandoffClient.DefaultHandoffFileName);
            await File.WriteAllTextAsync(handoffPath, JsonSerializer.Serialize(new HostInvitationHandoffFileDto(
                created.Id,
                backend.BaseUrl,
                created.Token,
                "RemoteDesktop Support",
                "Onboard PC",
                "MUM-LAPTOP",
                DevicePermissionBundles.ViewAndAudio,
                true,
                created.ExpiresAt,
                DateTimeOffset.UtcNow,
                created.ExpiresAt), WebJson));

            var verify = await HostInvitationHandoffClient.LoadAndVerifyAsync(
                handoffPath,
                pkgRoot,
                anon,
                requireManifest: false);
            Assert.True(verify.IsValid);

            await vm.RefreshAllAsync();
            Assert.Equal(InvitationLifecycleState.AwaitingHostConsent, Assert.Single(vm.FilteredInvitations, x => x.Id == created.Id).LifecycleState);

            // 3. Host enrols -> Controller approves -> Host marks Online -> Active
            var hostKey = new DeviceIdentityService().CreateDeviceKeyPair();
            var enrolRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
                "MUM-LAPTOP",
                "Windows 11 x64",
                "1.0.0-stage2g1",
                hostKey.PublicKeyBase64,
                created.Token,
                new DeviceCapabilitiesDto(1, true, true, "VP8", false, true),
                "HW-MUM-2G1"), WebJson);
            enrolRes.EnsureSuccessStatusCode();
            var enrolled = (await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;

            await vm.RefreshAllAsync();
            Assert.Equal(InvitationLifecycleState.EnrolmentPending, Assert.Single(vm.FilteredInvitations, x => x.Id == created.Id).LifecycleState);

            await vm.ApproveDeviceAsync(enrolled.Id);
            await vm.RefreshAllAsync();
            Assert.Equal(InvitationLifecycleState.Approved, Assert.Single(vm.FilteredInvitations, x => x.Id == created.Id).LifecycleState);

            using (var authHttp = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) })
            {
                authHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", client.AccessToken);
                (await authHttp.PatchAsJsonAsync($"/api/devices/{enrolled.Id}/status", new UpdateDeviceStatusDto(DeviceStatus.Online), WebJson)).EnsureSuccessStatusCode();
            }

            await vm.RefreshAllAsync();
            var finalItem = Assert.Single(vm.FilteredInvitations, x => x.Id == created.Id);
            Assert.Equal(InvitationLifecycleState.Active, finalItem.LifecycleState);
            Assert.Equal("Ready to connect", finalItem.ConnectionAvailabilityText);
        }
        finally
        {
            if (Directory.Exists(cfgDir)) Directory.Delete(cfgDir, recursive: true);
            if (Directory.Exists(pkgRoot)) Directory.Delete(pkgRoot, recursive: true);
        }
    }
}
