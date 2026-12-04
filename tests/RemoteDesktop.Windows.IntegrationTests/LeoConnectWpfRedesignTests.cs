using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Threading;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Controller;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class LeoConnectWpfRedesignTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private sealed class NoopClipboard : IClipboardService
    {
        public void SetText(string text) { }
    }

    private sealed class AlwaysConfirm : IConfirmationService
    {
        public bool Confirm(string title, string message, bool isDestructive = false) => true;
    }

    private sealed class StubStepUp : IStepUpAuthPrompt
    {
        public Task<StepUpPromptResult> PromptAsync(string actionTitle, string actionDetail, bool mfaEnabled) =>
            Task.FromResult(new StepUpPromptResult(true, "LeoWpfAdmin#2026!"));
    }

    [Fact]
    [Trait("Category", "LeoConnect")]
    public async Task LeoConnectWpf_HidesWorkspaceBeforeSignIn_EnforcesRoleSeparation_AndExposesProfile()
    {
        const string adminEmail = "wpf-leo-admin@example.com";
        const string adminPass = "LeoWpfAdmin#2026!";
        const string ctrlEmail = "wpf-leo-ctrl@example.com";
        const string ctrlPass = "LeoWpfCtrl#2026!";

        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: true);
        await backend.StartAsync();

        using (var http = new HttpClient { BaseAddress = new Uri(backend.BaseUrl) })
        {
            var setupRes = await http.PostAsJsonAsync(
                "/api/auth/setup",
                new AdminSetupRequestDto(adminEmail, "Leo Admin", adminPass),
                WebJson);
            setupRes.EnsureSuccessStatusCode();
            var adminLogin = (await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminLogin.AccessToken);

            var createCtrl = await http.PostAsJsonAsync(
                "/api/users",
                new CreateUserRequestDto(ctrlEmail, "Leo Controller", AppRoles.Controller, ctrlPass),
                WebJson);
            createCtrl.EnsureSuccessStatusCode();
        }

        var cfgStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var cfgDir);
        try
        {
            await RunOnStaAsync(async () =>
            {
                var client = new SessionClient(cfgStore);
                var win = new MainWindow(client, cfgStore, new NoopClipboard(), new AlwaysConfirm(), new StubStepUp());
                try
                {
                    // 1. Before authentication: dedicated Leo Connect auth shell visible, dashboard shell hidden, legacy status removed
                    Assert.Equal("Leo Connect", win.Title);
                    Assert.Equal(Visibility.Visible, win.AuthShellGrid.Visibility);
                    Assert.Equal(Visibility.Collapsed, win.AuthenticatedShellGrid.Visibility);
                    Assert.Equal(Visibility.Collapsed, win.ActivityFooterBorder.Visibility);
                    Assert.DoesNotContain("Ready. Configure backend URL", win.ActivityStatusText.Text, StringComparison.OrdinalIgnoreCase);

                    // 2. Controller cannot sign into Administrator portal
                    await win.SignInProgrammaticallyAsync(backend.BaseUrl, ctrlEmail, ctrlPass, expectedRole: AppRoles.Administrator);
                    Assert.False(client.IsSignedIn);
                    Assert.Equal(Visibility.Visible, win.AuthShellGrid.Visibility);
                    Assert.Equal(Visibility.Collapsed, win.AuthenticatedShellGrid.Visibility);

                    // 3. Controller signs into Controller portal -> Controller workspace shown, Admin nav hidden
                    await win.SignInProgrammaticallyAsync(backend.BaseUrl, ctrlEmail, ctrlPass, expectedRole: AppRoles.Controller);
                    Assert.True(client.IsSignedIn);
                    Assert.Equal(Visibility.Collapsed, win.AuthShellGrid.Visibility);
                    Assert.Equal(Visibility.Visible, win.AuthenticatedShellGrid.Visibility);
                    Assert.Contains("Controller Workspace", win.RoleWorkspaceBadgeText.Text, StringComparison.Ordinal);
                    Assert.Equal(Visibility.Collapsed, win.NavUsersButton.Visibility);
                    Assert.Equal(Visibility.Collapsed, win.NavAuditButton.Visibility);
                    Assert.Equal(Visibility.Collapsed, win.NavNetworkButton.Visibility);

                    // 4. Sidebar audit: "My Profile" is the 2nd menu item, and internal technical / account footer text is absent
                    var navButtons = win.SidebarNavStack.Children.OfType<System.Windows.Controls.Button>().ToList();
                    Assert.True(navButtons.Count >= 2);
                    Assert.Same(win.NavOverviewButton, navButtons[0]);
                    Assert.Same(win.NavProfileButton, navButtons[1]);
                    Assert.Equal("My Profile", win.NavProfileLabel.Text);
                    Assert.Null(win.FindName("SignedInUserRoleText"));
                    Assert.Null(win.FindName("MediaStatusText"));

                    // 5. My Profile section displays account details & updates display name via backend API
                    win.NavigateToSection(AdminNavSection.Profile);
                    Assert.Equal(Visibility.Visible, win.ProfileView.Visibility);
                    Assert.Equal("My Profile", win.ProfilePageHeadingText.Text);
                    Assert.Equal(ctrlEmail, win.ProfileSummaryEmailText.Text);
                    var updated = await client.UpdateProfileAsync("Updated Controller Name");
                    Assert.Equal("Updated Controller Name", updated.DisplayName);

                    // 6. Universal Host architecture: Host Identity Designer removed; Email 2FA & Host Credits available in Profile
                    Assert.Null(win.FindName("HostDesignerView"));
                    Assert.Null(win.FindName("NavHostDesignerButton"));
                    Assert.NotNull(win.FindName("RememberMeCheckBox"));
                    Assert.NotNull(win.FindName("ToggleEmailTwoFactorButton"));
                    Assert.NotNull(win.FindName("RedeemCreditCodeBox"));
                    Assert.Equal(Visibility.Collapsed, win.ServerMigrationCard.Visibility);

                    // 7. Sign out hides dashboard immediately & restores Leo Connect Auth screen
                    await win.SignOutProgrammaticallyAsync();
                    Assert.False(client.IsSignedIn);
                    Assert.Equal(Visibility.Visible, win.AuthShellGrid.Visibility);
                    Assert.Equal(Visibility.Collapsed, win.AuthenticatedShellGrid.Visibility);

                    // 8. Administrator signs into Administrator portal -> Administrator Console shown (incl. People & Accounts + Server Migration)
                    await win.SignInProgrammaticallyAsync(backend.BaseUrl, adminEmail, adminPass, expectedRole: AppRoles.Administrator);
                    Assert.True(client.IsSignedIn);
                    Assert.Contains("Administrator Console", win.RoleWorkspaceBadgeText.Text, StringComparison.Ordinal);
                    Assert.Equal(Visibility.Visible, win.NavUsersButton.Visibility);
                    Assert.Equal(Visibility.Visible, win.NavAuditButton.Visibility);
                    Assert.Equal(Visibility.Visible, win.NavNetworkButton.Visibility);
                    win.NavigateToSection(AdminNavSection.Settings);
                    Assert.Equal(Visibility.Visible, win.ServerMigrationCard.Visibility);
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
    [Trait("Category", "MasterSpec")]
    public void RememberMe_DpapiStorage_EncryptsRefreshTokenNeverStoresPlaintext_AndClearsOnLogout()
    {
        var cfgStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var cfgDir);
        try
        {
            const string secretRefreshToken = "RT_SUPER_SECRET_TOKEN_987654321";
            cfgStore.SaveRememberedSession("https://rdp.example.com", "remember@example.com", secretRefreshToken);

            // Plaintext refresh token MUST NOT appear on disk in either config or encrypted DPAPI blob
            var configPath = cfgStore.ResolveConfigPath();
            var sessionPath = cfgStore.ResolveRememberedSessionPath();
            Assert.True(File.Exists(configPath));
            Assert.True(File.Exists(sessionPath));
            Assert.DoesNotContain(secretRefreshToken, File.ReadAllText(configPath), StringComparison.Ordinal);
            Assert.DoesNotContain(secretRefreshToken, System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(sessionPath)), StringComparison.Ordinal);

            // Decrypts cleanly for current Windows user
            var loaded = cfgStore.LoadRememberedSession();
            Assert.NotNull(loaded);
            Assert.Equal("https://rdp.example.com", loaded!.BackendBaseUrl);
            Assert.Equal("remember@example.com", loaded.Email);
            Assert.Equal(secretRefreshToken, loaded.RefreshToken);

            // Logout / revocation clears remembered session completely
            cfgStore.ClearRememberedSession();
            Assert.Null(cfgStore.LoadRememberedSession());
            Assert.False(File.Exists(sessionPath));
        }
        finally
        {
            try { Directory.Delete(cfgDir, recursive: true); } catch { }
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
