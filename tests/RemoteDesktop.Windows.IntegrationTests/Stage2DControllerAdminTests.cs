using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Windows;
using System.Windows.Threading;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

public sealed class Stage2DControllerAdminTests
{
    private sealed class RecordingClipboardService : IClipboardService
    {
        public string? LastText { get; private set; }
        public List<string> History { get; } = new();
        public void SetText(string text)
        {
            LastText = text;
            History.Add(text);
        }
    }

    private sealed class ScriptedConfirmationService : IConfirmationService
    {
        public bool NextAnswer { get; set; } = true;
        public List<(string Title, string Message, bool Destructive)> Prompts { get; } = new();

        public bool Confirm(string title, string message, bool isDestructive = false)
        {
            Prompts.Add((title, message, isDestructive));
            return NextAnswer;
        }
    }

    private sealed class ScriptedStepUpPrompt : IStepUpAuthPrompt
    {
        private readonly string _password;
        public int PromptCount { get; private set; }
        public bool ShouldConfirm { get; set; } = true;

        public ScriptedStepUpPrompt(string password) => _password = password;

        public Task<StepUpPromptResult> PromptAsync(string actionTitle, string actionDetail, bool mfaEnabled)
        {
            PromptCount++;
            return Task.FromResult(ShouldConfirm
                ? new StepUpPromptResult(true, _password)
                : new StepUpPromptResult(false, string.Empty));
        }
    }

    private static async Task<LoginResponseDto> BootstrapAdminAsync(string baseUrl, string email, string password)
    {
        using var http = new HttpClient { BaseAddress = new Uri(baseUrl) };
        var res = await http.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(email, "Stage2D Admin", password), MultiEndpointTestHelpers.WebJsonOptions);
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions))!;
    }

    private static async Task<DeviceDto> EnrolDeviceAsync(
        string baseUrl,
        string displayName,
        string enrolmentToken,
        string hardwareId)
    {
        var key = new DeviceIdentityService().CreateDeviceKeyPair();
        using var http = new HttpClient { BaseAddress = new Uri(baseUrl) };
        var res = await http.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            displayName,
            "Windows 11 x64",
            "1.0.0",
            key.PublicKeyBase64,
            enrolmentToken,
            new DeviceCapabilitiesDto(2, true, true, "VP8", false, true),
            hardwareId), MultiEndpointTestHelpers.WebJsonOptions);
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<DeviceDto>(MultiEndpointTestHelpers.WebJsonOptions))!;
    }

    [Fact]
    [Trait("Category", "Stage2DAdministration")]
    public async Task AdminViewModel_DashboardInvitationsDevicesUsersPermissionsSessionsAuditAndTrust_WorkEndToEnd()
    {
        const string adminPass = "AdminPass#2026!";
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: true);
        await backend.StartAsync();

        var adminAuth = await BootstrapAdminAsync(backend.BaseUrl, "admin-ui@remotedesktop.local", adminPass);
        Assert.NotNull(adminAuth);

        var cfg1 = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var dir1);
        var cfg2 = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var dir2);
        var cfgViewer = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var dirViewer);
        try
        {
            await RunOnStaAsync(async () =>
            {
                var staDispatcher = Dispatcher.CurrentDispatcher;
                Action<Action> dispatchUi = action =>
                {
                    if (staDispatcher.CheckAccess())
                        action();
                    else
                        staDispatcher.InvokeAsync(action);
                };

                await using var adminClient = new SessionClient(cfg1);
                var clipboard = new RecordingClipboardService();
                var confirm = new ScriptedConfirmationService();
                var stepUp = new ScriptedStepUpPrompt(adminPass);
                var vm = new ControllerAdminViewModel(adminClient, clipboard, confirm, stepUp, dispatchUi);

            // 1. Disconnected / API failure error state
            var unreachableUrl = "http://127.0.0.1:1";
            var diagDown = await adminClient.CheckBackendConnectivityAsync(unreachableUrl);
            Assert.False(diagDown.Reachable);

            // Sign in on primary admin Controller -> auto-trusted
            await adminClient.SignInAsync(backend.BaseUrl, "admin-ui@remotedesktop.local", adminPass);
            vm.NotifyAuthChanged();
            await vm.RefreshAllAsync();
            Assert.False(vm.HasError);
            Assert.Equal(ControllerTrustStatus.Trusted, vm.CurrentControllerTrustStatus);

            // Register a second Controller workstation -> starts PendingApproval
            await using var secondCtrlClient = new SessionClient(cfg2);
            await secondCtrlClient.SignInAsync(backend.BaseUrl, "admin-ui@remotedesktop.local", adminPass);
            Assert.Equal(ControllerTrustStatus.PendingApproval, secondCtrlClient.CurrentControllerTrustStatus);

            // Refresh admin VM -> sees both Controller devices & trust counts
            await vm.RefreshAllAsync();
            Assert.Equal(1, vm.TrustedControllersCount);
            Assert.Equal(1, vm.PendingControllersCount);

            // 2. Invitation creation (ViewAndAudio bundle) + safe clipboard copy (no secret in status banner)
            var invite = await vm.CreateInvitationAsync(
                "FINANCE-LAPTOP",
                DevicePermissionBundles.ViewAndAudio,
                expiresInMinutes: 30,
                enableUnattended: true,
                autoApprove: false);
            var rawToken = invite.Token;
            var statusAfterCopyCode = vm.CopyLatestInvitationCode();
            var statusAfterCopyLink = vm.CopyLatestInvitationLink();
            Assert.Equal(rawToken, clipboard.History[0]);
            Assert.Contains(rawToken, clipboard.History[1], StringComparison.Ordinal);
            Assert.DoesNotContain(rawToken, statusAfterCopyCode, StringComparison.Ordinal);
            Assert.DoesNotContain(rawToken, statusAfterCopyLink, StringComparison.Ordinal);
            Assert.DoesNotContain(rawToken, vm.StatusBannerText, StringComparison.Ordinal);
            Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(statusAfterCopyCode));
            Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(statusAfterCopyLink));

            // Create second invitation and revoke it
            var revokedInvite = await vm.CreateInvitationAsync(
                "TEMP-PC",
                DevicePermissionBundles.StandardRemoteControl,
                expiresInMinutes: 15,
                enableUnattended: false,
                autoApprove: false);
            await vm.RevokeInvitationAsync(revokedInvite.Id);
            Assert.Contains(vm.FilteredInvitations, i => i.Id == revokedInvite.Id && i.Status == "Revoked");

            // 3. Host enrols using first invitation -> PendingApproval -> Approve
            var pendingDevice = await EnrolDeviceAsync(backend.BaseUrl, "FINANCE-LAPTOP", rawToken, "HW-2D-01");
            await vm.RefreshAllAsync();
            Assert.Contains(vm.PendingApprovalDevices, d => d.Id == pendingDevice.Id);

            // Create another host & reject it to verify reject workflow
            var rejectInvite = await vm.CreateInvitationAsync("REJECT-HOST", DevicePermission.ViewScreen, 15, false, false);
            var rejectDev = await EnrolDeviceAsync(backend.BaseUrl, "REJECT-HOST", rejectInvite.Token, "HW-2D-REJ");
            await vm.RejectDeviceAsync(rejectDev.Id);
            Assert.Contains(vm.FilteredDevices, d => d.Id == rejectDev.Id && d.Status == DeviceStatus.Revoked);

            // Approve primary host, mark online, rename it
            await vm.ApproveDeviceAsync(pendingDevice.Id);
            await vm.ToggleDeviceUnattendedAsync(pendingDevice.Id, true);
            using (var http = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) })
            {
                http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminClient.AccessToken);
                var stRes = await http.PatchAsJsonAsync($"/api/devices/{pendingDevice.Id}/status", new UpdateDeviceStatusDto(DeviceStatus.Online));
                stRes.EnsureSuccessStatusCode();
            }
            var renamed = await vm.RenameDeviceAsync(pendingDevice.Id, "FINANCE-EXEC-01");
            Assert.Equal("FINANCE-EXEC-01", renamed.DisplayName);

            // 4. User creation, Controller role & permission updates
            var viewer = await vm.CreateUserAsync("viewer2d@remotedesktop.local", "Standard Controller", AppRoles.Controller, "ViewerPass#2026!");
            await vm.SavePermissionAsync(viewer.Id, pendingDevice.Id, DevicePermissionBundles.ViewAndAudio, allowUnattended: true);

            // 5. Connect session on trusted primary controller, transition Authorised -> RelayConnecting -> Connected, inspect & terminate cleanly
            var (session, _) = await adminClient.ConnectToDeviceAsync(renamed, unattended: true);
            using (var http = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) })
            {
                http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminClient.AccessToken);
                var relayRes = await http.PostAsJsonAsync(
                    $"/api/sessions/{session.Id}/transition",
                    new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "Starting relay"),
                    MultiEndpointTestHelpers.WebJsonOptions);
                relayRes.EnsureSuccessStatusCode();

                var connRes = await http.PostAsJsonAsync(
                    $"/api/sessions/{session.Id}/transition",
                    new TransitionSessionRequestDto(
                        SessionState.Connected,
                        new SelectedCandidatePairDto(session.Id, "relay", "relay", "udp", "127.0.0.1:3478", "succeeded"),
                        "Connected for Stage 2D admin verification"),
                    MultiEndpointTestHelpers.WebJsonOptions);
                connRes.EnsureSuccessStatusCode();
            }

            await vm.RefreshAllAsync();
            var sessionRow = Assert.Single(vm.FilteredSessions, s => s.Id == session.Id);
            Assert.Equal(SessionState.Connected, sessionRow.State);
            await vm.TerminateSessionAsync(sessionRow, "Admin terminated from Sessions view");
            Assert.Empty(vm.FilteredSessions); // ActiveOnly hides terminated session
            vm.SessionFilter = "All";
            Assert.Contains(vm.FilteredSessions, s => s.Id == session.Id && s.State == SessionState.Revoked);

            // 6. Approve second Controller -> Revoke second Controller (confirms step-up prompt was invoked)
            await vm.ApproveControllerDeviceAsync(secondCtrlClient.ControllerDeviceId);
            await vm.RevokeControllerDeviceAsync(secondCtrlClient.ControllerDeviceId);
            Assert.True(stepUp.PromptCount >= 1);
            Assert.Contains(vm.ControllerDevices, c => c.Id == secondCtrlClient.ControllerDeviceId && c.TrustStatus == ControllerTrustStatus.Revoked);

            // 7. Revoke host device terminates a fresh active session automatically
            var (session2, _) = await adminClient.ConnectToDeviceAsync(renamed, unattended: true);
            await vm.RevokeDeviceAsync(renamed.Id);
            vm.SessionFilter = "ActiveOnly";
            Assert.DoesNotContain(vm.FilteredSessions, s => s.HostDeviceId == renamed.Id);
            vm.SessionFilter = "All";
            Assert.Contains(vm.FilteredSessions, s => s.Id == session2.Id && s.State == SessionState.Revoked);

            // 8. Audit filtering + secret redaction
            await vm.RefreshAuditAsync();
            vm.AuditCategoryFilter = "Invitations";
            Assert.NotEmpty(vm.FilteredAuditEntries);
            vm.AuditCategoryFilter = "All";
            Assert.All(vm.FilteredAuditEntries, entry => Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(entry.Summary)));

            // 9. Controller sign-in hides Admin sections & restricts Admin operations while permitting Host invitations
            await using var viewerClient = new SessionClient(cfgViewer);
            await viewerClient.SignInAsync(backend.BaseUrl, "viewer2d@remotedesktop.local", "ViewerPass#2026!");
            var viewerVm = new ControllerAdminViewModel(viewerClient, clipboard, confirm, stepUp);
            viewerVm.NotifyAuthChanged();
            await viewerVm.RefreshAllAsync();
            Assert.True(viewerVm.IsController);
            Assert.False(viewerVm.CanAccessAdminSections);
            Assert.True(viewerVm.CanManageInvitations);
            Assert.True(viewerVm.CanInitiateControl);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                viewerVm.CreateUserAsync("blocked@remotedesktop.local", "Blocked", AppRoles.Controller, "BlockedPass#2026!"));
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                viewerVm.ApproveDeviceAsync(pendingDevice.Id));

            // 10. Simulate API failure & backend outage -> dashboard surfaces error state cleanly without leaking secrets
            await Assert.ThrowsAsync<InvalidOperationException>(() => vm.RevokeDeviceAsync(Guid.NewGuid()));
            await backend.DisposeAsync();
            await vm.RefreshAllAsync();
            Assert.True(vm.HasError);
            Assert.True(vm.IsDisconnected);
            Assert.False(string.IsNullOrWhiteSpace(vm.ErrorMessage));
            });
        }
        finally
        {
            try { Directory.Delete(dir1, recursive: true); } catch { }
            try { Directory.Delete(dir2, recursive: true); } catch { }
            try { Directory.Delete(dirViewer, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2DAdministration")]
    public async Task ControllerWpfMainWindow_AdminNavigationInvitationCopyAndViewerGating_WorkOnStaUiThread()
    {
        const string adminPass = "AdminUiPass#2026!";
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: true);
        await backend.StartAsync();
        await BootstrapAdminAsync(backend.BaseUrl, "wpf-admin@remotedesktop.local", adminPass);

        var cfgAdmin = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var dirAdmin);
        var cfgViewer = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var dirViewer);
        try
        {
            await RunOnStaAsync(async () =>
            {
                var adminClient = new SessionClient(cfgAdmin);
                var clipboard = new RecordingClipboardService();
                var confirm = new ScriptedConfirmationService();
                var stepUp = new ScriptedStepUpPrompt(adminPass);

                var win = new MainWindow(adminClient, cfgAdmin, clipboard, confirm, stepUp);
                await win.SignInProgrammaticallyAsync(backend.BaseUrl, "wpf-admin@remotedesktop.local", adminPass);

                Assert.Equal(Visibility.Visible, win.NavInvitationsButton.Visibility);
                Assert.Equal(Visibility.Visible, win.NavUsersButton.Visibility);
                Assert.Equal(Visibility.Visible, win.NavAuditButton.Visibility);

                // Exercise all navigation sections
                foreach (var section in Enum.GetValues<AdminNavSection>())
                {
                    win.NavigateToSection(section);
                }

                // Generate and copy invitation via ViewModel on live WPF window
                win.NavigateToSection(AdminNavSection.Invitations);
                var inv = await win.AdminViewModel.CreateInvitationAsync(
                    "WPF-UI-HOST",
                    DevicePermissionBundles.StandardRemoteControl,
                    expiresInMinutes: 20,
                    enableUnattended: true,
                    autoApprove: false);
                var raw = inv.Token;
                win.AdminViewModel.CopyLatestInvitationCode();
                await Dispatcher.Yield();

                Assert.Equal(raw, clipboard.LastText);
                Assert.DoesNotContain(raw, win.ActivityStatusText.Text, StringComparison.Ordinal);

                // Create Controller account, sign out and sign in as Controller -> Admin nav collapsed, Invitations visible
                await win.AdminViewModel.CreateUserAsync("wpf-viewer@remotedesktop.local", "WPF Controller", AppRoles.Controller, "ViewerUiPass#2026!");
                await win.SignOutProgrammaticallyAsync();

                var viewerClient = new SessionClient(cfgViewer);
                var winViewer = new MainWindow(viewerClient, cfgViewer, clipboard, confirm, stepUp);
                await winViewer.SignInProgrammaticallyAsync(backend.BaseUrl, "wpf-viewer@remotedesktop.local", "ViewerUiPass#2026!");

                Assert.Equal(Visibility.Visible, winViewer.NavInvitationsButton.Visibility);
                Assert.Equal(Visibility.Collapsed, winViewer.NavUsersButton.Visibility);
                Assert.Equal(Visibility.Collapsed, winViewer.NavAuditButton.Visibility);
                Assert.Equal(Visibility.Collapsed, winViewer.NavNetworkButton.Visibility);

                win.Close();
                winViewer.Close();
            }).WaitAsync(TimeSpan.FromSeconds(30));
        }
        finally
        {
            try { Directory.Delete(dirAdmin, recursive: true); } catch { }
            try { Directory.Delete(dirViewer, recursive: true); } catch { }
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
