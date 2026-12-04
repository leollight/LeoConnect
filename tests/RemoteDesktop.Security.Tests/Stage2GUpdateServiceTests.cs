using System.IO;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemoteDesktop.Contracts.Updates;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Security.Tests;

public sealed class Stage2GUpdateServiceTests
{
    private sealed class FakeAuthenticodeVerifier : IAuthenticodeVerifier
    {
        private readonly AuthenticodeVerificationResult _result;

        public FakeAuthenticodeVerifier(AuthenticodeVerificationResult result) => _result = result;

        public AuthenticodeVerificationResult VerifyFile(string filePath) => _result;
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;

        public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) => _handler = handler;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(_handler(request));
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public void ReleaseVersionComparer_OrdersStageAndReleaseVersionsCorrectly()
    {
        Assert.True(ReleaseVersionComparer.Compare("1.0.0-stage2g", "1.0.0-stage2f") > 0);
        Assert.True(ReleaseVersionComparer.Compare("1.0.0", "1.0.0-stage2g") > 0);
        Assert.True(ReleaseVersionComparer.Compare("1.0.1", "1.0.0") > 0);
        Assert.Equal(0, ReleaseVersionComparer.Compare("v1.0.0-stage2g", "1.0.0-stage2g"));
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public async Task ReleaseUpdateService_RejectsHttpUrl_AndSha256Mismatch_AndUnsignedPayload()
    {
        using var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
        using var http = new HttpClient(handler);
        var service = new ReleaseUpdateService(
            http,
            new FakeAuthenticodeVerifier(new AuthenticodeVerificationResult(false, null, "Not signed")),
            allowInsecureLoopbackForTesting: false);

        var checkHttp = await service.CheckForUpdateAsync("http://updates.example.com/manifest.json", "1.0.0-stage2g", CancellationToken.None);
        Assert.False(checkHttp.UpdateAvailable);
        Assert.Contains("HTTPS", checkHttp.UserMessage, StringComparison.OrdinalIgnoreCase);

        // Now test SHA-256 rejection using valid HTTPS URL and fake handler
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-upd-reject-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var zipPath = CreateTestUpdateZip(tempRoot, "new.zip", "RemoteDesktop.Controller.exe", "v2-binary");
            var zipBytes = await File.ReadAllBytesAsync(zipPath);

            using var httpsHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(zipBytes)
            });
            using var httpsClient = new HttpClient(httpsHandler);
            var strictService = new ReleaseUpdateService(
                httpsClient,
                new FakeAuthenticodeVerifier(new AuthenticodeVerificationResult(false, null, "No signature")));

            var targetDir = Path.Combine(tempRoot, "Installed");
            Directory.CreateDirectory(targetDir);
            await File.WriteAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe"), "v1-binary");

            var badShaManifest = new ReleaseManifestDto(
                "RemoteDesktop.Controller",
                "1.0.1",
                "17763",
                "https://updates.example.com/pkg.zip",
                new string('0', 64),
                zipBytes.Length,
                "Bug fixes",
                RequireAuthenticodeSignature: false,
                DateTimeOffset.UtcNow);

            var badHashRes = await strictService.DownloadAndApplyUpdateAsync(
                badShaManifest,
                targetDir,
                "RemoteDesktop.Controller.exe",
                progress: null,
                CancellationToken.None);
            Assert.False(badHashRes.Success);
            Assert.Contains("integrity", badHashRes.UserMessage, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("v1-binary", await File.ReadAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe")));

            // Good SHA-256, but RequireAuthenticodeSignature=true with unsigned verifier
            var goodSha = Convert.ToHexString(SHA256.HashData(zipBytes)).ToLowerInvariant();
            var unsignedManifest = badShaManifest with { Sha256 = goodSha, RequireAuthenticodeSignature = true };
            var unsignedRes = await strictService.DownloadAndApplyUpdateAsync(
                unsignedManifest,
                targetDir,
                "RemoteDesktop.Controller.exe",
                progress: null,
                CancellationToken.None);
            Assert.False(unsignedRes.Success);
            Assert.Contains("signed", unsignedRes.UserMessage, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("v1-binary", await File.ReadAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe")));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G")]
    public async Task ReleaseUpdateService_AppliesValidUpdate_PreservesUserConfig_AndRollsBackOnSwapFailure()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-upd-ok-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var zipPath = CreateTestUpdateZip(tempRoot, "release.zip", "RemoteDesktop.Controller.exe", "v2-binary-payload");
            var zipBytes = await File.ReadAllBytesAsync(zipPath);
            var sha = Convert.ToHexString(SHA256.HashData(zipBytes)).ToLowerInvariant();

            var manifest = new ReleaseManifestDto(
                "RemoteDesktop.Controller",
                "1.0.1",
                "17763",
                "https://updates.example.com/release.zip",
                sha,
                zipBytes.Length,
                "Security and UI improvements",
                RequireAuthenticodeSignature: true,
                DateTimeOffset.UtcNow);

            using var handler = new StubHttpMessageHandler(req =>
            {
                if (req.RequestUri!.AbsolutePath.EndsWith("manifest.json", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(JsonSerializer.Serialize(manifest), Encoding.UTF8, "application/json")
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(zipBytes)
                };
            });
            using var client = new HttpClient(handler);
            var updater = new ReleaseUpdateService(
                client,
                new FakeAuthenticodeVerifier(new AuthenticodeVerificationResult(true, "CN=RemoteDesktop", "Signed")));

            var check = await updater.CheckForUpdateAsync("https://updates.example.com/manifest.json", "1.0.0-stage2g", CancellationToken.None);
            Assert.True(check.UpdateAvailable);
            Assert.Equal("1.0.1", check.LatestVersion);

            var targetDir = Path.Combine(tempRoot, "Programs", "Controller");
            var userDataDir = Path.Combine(tempRoot, "UserData");
            Directory.CreateDirectory(targetDir);
            Directory.CreateDirectory(userDataDir);
            await File.WriteAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe"), "v1-binary-payload");
            await File.WriteAllTextAsync(Path.Combine(userDataDir, "controller-config.json"), "{\"Theme\":\"Dark\"}");

            // 1. Simulate swap fault -> verifies automatic rollback leaves v1 intact
            var rollbackRes = await updater.DownloadAndApplyUpdateAsync(
                manifest,
                targetDir,
                "RemoteDesktop.Controller.exe",
                progress: null,
                CancellationToken.None,
                beforeSwapFaultHook: _ => throw new IOException("Simulated disk write lock"));
            Assert.False(rollbackRes.Success);
            Assert.True(rollbackRes.RolledBack);
            Assert.Equal("v1-binary-payload", await File.ReadAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe")));
            Assert.Equal("{\"Theme\":\"Dark\"}", await File.ReadAllTextAsync(Path.Combine(userDataDir, "controller-config.json")));

            // 2. Clean apply succeeds and keeps separate user data untouched
            var applyRes = await updater.DownloadAndApplyUpdateAsync(
                manifest,
                targetDir,
                "RemoteDesktop.Controller.exe",
                progress: null,
                CancellationToken.None);
            Assert.True(applyRes.Success);
            Assert.False(applyRes.RolledBack);
            Assert.True(applyRes.RestartRequired);
            Assert.Equal("v2-binary-payload", await File.ReadAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe")));
            Assert.Equal("{\"Theme\":\"Dark\"}", await File.ReadAllTextAsync(Path.Combine(userDataDir, "controller-config.json")));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    private static string CreateTestUpdateZip(string rootDir, string zipName, string exeName, string exeContent)
    {
        var staging = Path.Combine(rootDir, $"zip-src-{Guid.NewGuid():N}");
        Directory.CreateDirectory(staging);
        File.WriteAllText(Path.Combine(staging, exeName), exeContent);
        var zipPath = Path.Combine(rootDir, zipName);
        ZipFile.CreateFromDirectory(staging, zipPath);
        return zipPath;
    }
}
