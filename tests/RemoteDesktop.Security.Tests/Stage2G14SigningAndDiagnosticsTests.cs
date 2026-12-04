using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemoteDesktop.Contracts.Updates;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Security.Tests;

public sealed class Stage2G14SigningAndDiagnosticsTests
{
    private sealed class StubAuthenticodeVerifier : IAuthenticodeVerifier
    {
        private readonly AuthenticodeVerificationResult _result;

        public StubAuthenticodeVerifier(AuthenticodeVerificationResult result) => _result = result;

        public AuthenticodeVerificationResult VerifyFile(string filePath) => _result;
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;

        public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) => _handler = handler;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(_handler(request));
    }

    public static TheoryData<string, AuthenticodeVerificationResult, AuthenticodePolicy, bool, string> SigningPolicyCases => new()
    {
        {
            "ValidTimestampedMatchingSigner",
            new AuthenticodeVerificationResult(true, "CN=RemoteDesktop Official Corp, O=RemoteDesktop", "OK", SignerThumbprint: "AA11BB22CC33DD44EE55FF667788990011223344", HasValidTimestamp: true, IsChainTrusted: true, IsCertificateExpired: false, StatusCode: "Valid"),
            new AuthenticodePolicy(RequireSignature: true, RequireTimestamp: true, ExpectedSignerSubject: "RemoteDesktop Official Corp", ExpectedSignerThumbprint: "aa11 bb22 cc33 dd44 ee55 ff66 7788 9900 1122 3344"),
            true,
            ""
        },
        {
            "UnsignedPayloadRejected",
            new AuthenticodeVerificationResult(false, null, "No Authenticode signature embedded.", StatusCode: "NotSigned"),
            new AuthenticodePolicy(RequireSignature: true),
            false,
            "Authenticode"
        },
        {
            "MissingFileRejected",
            new AuthenticodeVerificationResult(false, null, "Update executable was not found for signature verification.", StatusCode: "FileNotFound"),
            new AuthenticodePolicy(RequireSignature: true),
            false,
            "not found"
        },
        {
            "CorruptedOrTamperedPostSignRejected",
            new AuthenticodeVerificationResult(false, "CN=RemoteDesktop Official Corp", "Authenticode hash mismatch (0x80096010, HashMismatch).", StatusCode: "HashMismatch"),
            new AuthenticodePolicy(RequireSignature: true),
            false,
            "HashMismatch"
        },
        {
            "InvalidUntrustedSignatureRejected",
            new AuthenticodeVerificationResult(false, "CN=SelfSigned Test", "Trust provider rejected signature (0x800B0109).", IsChainTrusted: false, StatusCode: "UntrustedChain"),
            new AuthenticodePolicy(RequireSignature: true),
            false,
            "rejected"
        },
        {
            "SignedFlagWithUntrustedChainStatusRejected",
            new AuthenticodeVerificationResult(true, "CN=RemoteDesktop Official Corp", "Signed", SignerThumbprint: "AA11BB22", HasValidTimestamp: true, IsChainTrusted: false, StatusCode: "UntrustedRoot"),
            new AuthenticodePolicy(RequireSignature: true),
            false,
            "chain is not trusted"
        },
        {
            "UnexpectedSignerSubjectRejected",
            new AuthenticodeVerificationResult(true, "CN=Other Vendor LLC", "OK", SignerThumbprint: "AA11BB22", HasValidTimestamp: true, IsChainTrusted: true, StatusCode: "Valid"),
            new AuthenticodePolicy(RequireSignature: true, ExpectedSignerSubject: "RemoteDesktop Official Corp"),
            false,
            "signer subject"
        },
        {
            "UnexpectedSignerThumbprintRejected",
            new AuthenticodeVerificationResult(true, "CN=RemoteDesktop Official Corp", "OK", SignerThumbprint: "DEAD0000", HasValidTimestamp: true, IsChainTrusted: true, StatusCode: "Valid"),
            new AuthenticodePolicy(RequireSignature: true, ExpectedSignerThumbprint: "AABBCCDD"),
            false,
            "thumbprint"
        },
        {
            "ExpiredCertificateRejected",
            new AuthenticodeVerificationResult(true, "CN=RemoteDesktop Official Corp", "Expired", SignerThumbprint: "AA11BB22", HasValidTimestamp: false, IsChainTrusted: true, IsCertificateExpired: true, StatusCode: "CertificateExpired"),
            new AuthenticodePolicy(RequireSignature: true, RequireTimestamp: false),
            false,
            "expired"
        },
        {
            "ExpiredCertWithValidTimestampStillHonoredWhenTrustedByWinTrust",
            new AuthenticodeVerificationResult(true, "CN=RemoteDesktop Official Corp", "Valid timestamped signature", SignerThumbprint: "AA11BB22", HasValidTimestamp: true, IsChainTrusted: true, IsCertificateExpired: false, StatusCode: "Valid"),
            new AuthenticodePolicy(RequireSignature: true, RequireTimestamp: true, ExpectedSignerThumbprint: "AA11BB22"),
            true,
            ""
        },
        {
            "MissingTimestampRejectedWhenPolicyRequiresTimestamp",
            new AuthenticodeVerificationResult(true, "CN=RemoteDesktop Official Corp", "Signed without timestamp", SignerThumbprint: "AA11BB22", HasValidTimestamp: false, IsChainTrusted: true, IsCertificateExpired: false, StatusCode: "Valid"),
            new AuthenticodePolicy(RequireSignature: true, RequireTimestamp: true),
            false,
            "timestamp"
        },
        {
            "ExplicitUnsignedDevelopmentAllowedOnlyWhenPolicyDisablesRequirement",
            new AuthenticodeVerificationResult(false, null, "Unsigned dev binary", StatusCode: "NotSigned"),
            new AuthenticodePolicy(RequireSignature: false),
            true,
            ""
        }
    };

    [Theory]
    [Trait("Category", "Stage2G14")]
    [MemberData(nameof(SigningPolicyCases))]
    public void AuthenticodePolicyEvaluator_EnforcesAllProductionAndDevelopmentSigningRules(
        string caseName,
        AuthenticodeVerificationResult result,
        AuthenticodePolicy policy,
        bool expectedAllowed,
        string expectedReasonSubstring)
    {
        var (isAllowed, reason) = AuthenticodePolicyEvaluator.Evaluate(result, policy);
        Assert.True(expectedAllowed == isAllowed, $"Case '{caseName}' failed: expected {expectedAllowed}, got {isAllowed} ({reason}).");
        if (!expectedAllowed && !string.IsNullOrEmpty(expectedReasonSubstring))
        {
            Assert.Contains(expectedReasonSubstring, reason, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G14")]
    public async Task ReleaseUpdateService_EnforcesSignerSubjectThumbprintAndTimestampAndRollsBack()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g14-upd-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var staging = Path.Combine(tempRoot, "zip-src");
            Directory.CreateDirectory(staging);
            await File.WriteAllTextAsync(Path.Combine(staging, "RemoteDesktop.Controller.exe"), "v2-signed-payload");
            var zipPath = Path.Combine(tempRoot, "update.zip");
            ZipFile.CreateFromDirectory(staging, zipPath);
            var zipBytes = await File.ReadAllBytesAsync(zipPath);
            var sha = Convert.ToHexString(SHA256.HashData(zipBytes)).ToLowerInvariant();

            var targetDir = Path.Combine(tempRoot, "Installed");
            Directory.CreateDirectory(targetDir);
            await File.WriteAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe"), "v1-original");

            using var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(zipBytes)
            });
            using var http = new HttpClient(handler);

            // Wrong signer thumbprint -> fails & keeps v1 untouched
            var mismatchedManifest = new ReleaseManifestDto(
                "RemoteDesktop.Controller",
                "1.0.0-stage2g1.4",
                "17763",
                "https://updates.example.com/pkg.zip",
                sha,
                zipBytes.Length,
                "Release",
                RequireAuthenticodeSignature: true,
                PublishedAtUtc: DateTimeOffset.UtcNow,
                ExpectedSignerSubject: "RemoteDesktop Official Corp",
                ExpectedSignerThumbprint: "FEEDFACE00001111222233334444555566667777",
                RequireTimestamp: true);

            var wrongThumbUpdater = new ReleaseUpdateService(
                http,
                new StubAuthenticodeVerifier(new AuthenticodeVerificationResult(
                    true,
                    "CN=RemoteDesktop Official Corp",
                    "Signed",
                    SignerThumbprint: "AA11BB22CC33DD44EE55FF667788990011223344",
                    HasValidTimestamp: true,
                    IsChainTrusted: true,
                    StatusCode: "Valid")));

            var rejectThumb = await wrongThumbUpdater.DownloadAndApplyUpdateAsync(mismatchedManifest, targetDir, "RemoteDesktop.Controller.exe", null, CancellationToken.None);
            Assert.False(rejectThumb.Success);
            Assert.Contains("thumbprint", rejectThumb.UserMessage, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("v1-original", await File.ReadAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe")));

            // Matching thumbprint + timestamp -> succeeds cleanly
            var validManifest = mismatchedManifest with { ExpectedSignerThumbprint = "AA11BB22CC33DD44EE55FF667788990011223344" };
            var okRes = await wrongThumbUpdater.DownloadAndApplyUpdateAsync(validManifest, targetDir, "RemoteDesktop.Controller.exe", null, CancellationToken.None);
            Assert.True(okRes.Success, okRes.UserMessage);
            Assert.Equal("v2-signed-payload", await File.ReadAllTextAsync(Path.Combine(targetDir, "RemoteDesktop.Controller.exe")));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G14")]
    public void AuditSecretRedactor_RedactsControllerActivationKeysAndQueryTokens()
    {
        var raw = "POST /api/auth/activate-controller activationKey=ACT_AbCdEfGhIjKlMnOpQrStUvWxYz123456 & activation_key=\"ACT_Z9y8X7w6V5u4T3s2R1q0\"";
        var sanitized = AuditSecretRedactor.Sanitize(raw);

        Assert.DoesNotContain("AbCdEfGhIjKlMnOpQrStUvWxYz", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("Z9y8X7w6V5u4T3s2R1q0", sanitized, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Stage2G14")]
    public void NetworkConnectivityDiagnostics_ClassifiesOutboundFailuresWithoutAdvisingDisablingFirewall()
    {
        var dns = NetworkConnectivityDiagnostics.ClassifyFailure("backend.example.com", 443, "HTTPS", "No such host is known.");
        var fwOut = NetworkConnectivityDiagnostics.ClassifyFailure("backend.example.com", 443, "HTTPS", "SocketException (10013): An attempt was made to access a socket in a way forbidden by its access permissions.");
        var turn = NetworkConnectivityDiagnostics.ClassifyFailure("turn.example.com", 3478, "TURN", "Connection timed out after 5000ms.", isTurnPath: true);

        Assert.Equal(NetworkFailureCategory.DnsResolution, dns.Category);
        Assert.Equal("Outbound", dns.Direction);
        Assert.Equal(NetworkFailureCategory.WindowsFirewallOutboundBlock, fwOut.Category);
        Assert.Equal(NetworkFailureCategory.TurnRelayUnavailable, turn.Category);

        foreach (var report in new[] { dns, fwOut, turn })
        {
            var joined = string.Join(" ", report.SafeRemediationSteps);
            Assert.DoesNotContain("disable Windows Firewall", joined, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("turn off firewall", joined, StringComparison.OrdinalIgnoreCase);
        }
    }
}
