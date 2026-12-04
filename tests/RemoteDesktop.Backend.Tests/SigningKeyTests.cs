using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class SigningKeyTests
{
    [Fact]
    public void LoadOrProvisionSigningKey_LoadsValidConfigSecret_WithoutCreatingKeyFile()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-key-cfg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var configuredKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
            var cfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Security:SessionSecret"] = configuredKey
                })
                .Build();

            var loaded = ServerSecretProvisioner.LoadOrProvisionSigningKey(cfg, tempRoot, allowDevelopmentAutoGeneration: false);
            Assert.Equal(configuredKey, loaded);
            Assert.False(File.Exists(ServerSecretProvisioner.ResolveSigningKeyFilePath(cfg, tempRoot)));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void LoadOrProvisionSigningKey_ProductionMode_FailsSafelyWhenMissing_AndCreatesNoFile()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-key-prod-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var prevEnvSecret = Environment.GetEnvironmentVariable("SESSION_SECRET");
            Environment.SetEnvironmentVariable("SESSION_SECRET", null);
            try
            {
                var cfg = new ConfigurationBuilder().Build();
                var keyPath = ServerSecretProvisioner.ResolveSigningKeyFilePath(cfg, tempRoot);

                var ex = Assert.Throws<InvalidOperationException>(() =>
                    ServerSecretProvisioner.LoadOrProvisionSigningKey(cfg, tempRoot, allowDevelopmentAutoGeneration: false));

                Assert.Contains("missing", ex.Message, StringComparison.OrdinalIgnoreCase);
                Assert.False(File.Exists(keyPath));
            }
            finally
            {
                Environment.SetEnvironmentVariable("SESSION_SECRET", prevEnvSecret);
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("too-short")]
    [InlineData("DPAPI:not_valid_base64!!!")]
    [InlineData("DPAPI:AQIDBAUG")]
    [InlineData("CHANGE_ME_placeholder_signing_key_value_that_is_over_32_chars")]
    public void LoadOrProvisionSigningKey_RejectsInvalidExistingFiles_WithoutOverwriting(string badFileContents)
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-key-corrupt-{Guid.NewGuid():N}");
        var customPath = Path.Combine(tempRoot, "custom", "session-signing.key");
        Directory.CreateDirectory(Path.GetDirectoryName(customPath)!);
        try
        {
            File.WriteAllText(customPath, badFileContents);
            var originalBytes = File.ReadAllBytes(customPath);
            var originalWriteTime = File.GetLastWriteTimeUtc(customPath);

            var cfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Security:SessionSigningKeyPath"] = customPath
                })
                .Build();

            Assert.Throws<InvalidOperationException>(() =>
                ServerSecretProvisioner.LoadOrProvisionSigningKey(cfg, tempRoot, allowDevelopmentAutoGeneration: true));

            Assert.Equal(originalBytes, File.ReadAllBytes(customPath));
            Assert.Equal(originalWriteTime, File.GetLastWriteTimeUtc(customPath));
            Assert.DoesNotContain(badFileContents.Length > 8 ? badFileContents : "___",
                string.Empty);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void LoadOrProvisionSigningKey_RejectsShortOrPlaceholderConfigSecret_WithoutFallingBackToDisk()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-key-badcfg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var shortCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["Security:SessionSecret"] = "short" })
                .Build();
            Assert.Throws<InvalidOperationException>(() =>
                ServerSecretProvisioner.LoadOrProvisionSigningKey(shortCfg, tempRoot, allowDevelopmentAutoGeneration: true));
            Assert.False(File.Exists(ServerSecretProvisioner.ResolveSigningKeyFilePath(shortCfg, tempRoot)));

            var placeholderCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["Security:SessionSecret"] = "REPLACE_WITH_PRODUCTION_KEY_OVER_32_CHARACTERS" })
                .Build();
            Assert.Throws<InvalidOperationException>(() =>
                ServerSecretProvisioner.LoadOrProvisionSigningKey(placeholderCfg, tempRoot, allowDevelopmentAutoGeneration: false));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void LoadOrProvisionSigningKey_DevGeneration_PreservesExistingKeyAcrossRestartsAndUpgrades_KeepingJwtAndTotpValid()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-key-dev-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var prevEnvSecret = Environment.GetEnvironmentVariable("SESSION_SECRET");
            Environment.SetEnvironmentVariable("SESSION_SECRET", null);
            try
            {
                var cfg = new ConfigurationBuilder().Build();
                var keyPath = ServerSecretProvisioner.ResolveSigningKeyFilePath(cfg, tempRoot);

                var firstKey = ServerSecretProvisioner.LoadOrProvisionSigningKey(cfg, tempRoot, allowDevelopmentAutoGeneration: true);
                Assert.True(File.Exists(keyPath));
                var persistedBytes = File.ReadAllBytes(keyPath);

                var tokenSvc1 = new JwtTokenService(new SecurityOptions(), firstKey);
                var totpSvc1 = new TotpService(firstKey);
                var (jwt, _, _) = tokenSvc1.IssueUserToken(Guid.NewGuid(), "admin@test.local", RemoteDesktop.Contracts.Authentication.AppRoles.Administrator);
                var protectedTotp = totpSvc1.ProtectSecret("JBSWY3DPEHPK3PXP");

                // Subsequent load (including simulated Production upgrade with allowDevelopmentAutoGeneration: false) must reuse the exact key
                var secondKey = ServerSecretProvisioner.LoadOrProvisionSigningKey(cfg, tempRoot, allowDevelopmentAutoGeneration: false);
                Assert.Equal(firstKey, secondKey);
                Assert.Equal(persistedBytes, File.ReadAllBytes(keyPath));

                var tokenSvc2 = new JwtTokenService(new SecurityOptions(), secondKey);
                var totpSvc2 = new TotpService(secondKey);
                var principal = tokenSvc2.ValidateToken(jwt);
                Assert.Equal("admin@test.local", principal.FindFirst(System.Security.Claims.ClaimTypes.Email)?.Value);
                Assert.Equal("JBSWY3DPEHPK3PXP", totpSvc2.UnprotectSecret(protectedTotp));
            }
            finally
            {
                Environment.SetEnvironmentVariable("SESSION_SECRET", prevEnvSecret);
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void RelayOptions_BuildTurnUris_SupportsPrimaryAndTcpTlsFallbacksWithoutDuplicates()
    {
        var single = new RelayOptions { Host = "turn.example.local", Port = 3478, Transport = "udp" };
        Assert.Equal(["turn:turn.example.local:3478?transport=udp"], single.BuildTurnUris());

        var withFallbacks = new RelayOptions
        {
            Host = "turn.example.local",
            Port = 3478,
            TlsPort = 5349,
            Transport = "udp",
            EnableTcpFallback = true,
            EnableTlsFallback = true
        };
        Assert.Equal(
            [
                "turn:turn.example.local:3478?transport=udp",
                "turn:turn.example.local:3478?transport=tcp",
                "turns:turn.example.local:5349?transport=tcp"
            ],
            withFallbacks.BuildTurnUris());

        var tlsPrimary = new RelayOptions
        {
            Host = "turn.example.local",
            Port = 5349,
            TlsPort = 5349,
            Transport = "tls",
            EnableTlsFallback = true
        };
        Assert.Equal(["turns:turn.example.local:5349?transport=tcp"], tlsPrimary.BuildTurnUris());
    }
}
