using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Security.Tests;

public sealed class Stage2DAdminSecurityTests
{
    [Fact]
    public void AuditSecretRedactor_RedactsSecrets_WhilePreservingMaskedTokenPreviews()
    {
        var jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3OCIsInJvbGUiOiJBZG1pbiJ9.signaturepartvalue123";
        var rawInvite = "ENR-A1B2C3D4-E5F60718";
        var rawPkg = "PKG-0011223344556677-8899AABBCCDDEEFF";
        var rawLink = $"remotedesktop://enrol?server=https%3A%2F%2Frdp.example&token={rawInvite}";

        var sanitized = AuditSecretRedactor.Sanitize(
            $"Auth Bearer {jwt}; password=SuperSecret#2026; turn_shared_secret=deadbeefcafebabe; invite={rawInvite}; pkg={rawPkg}; link={rawLink}; preview=ENR-A1B2…");

        Assert.DoesNotContain(jwt, sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain(rawInvite, sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain(rawPkg, sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("SuperSecret#2026", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("deadbeefcafebabe", sanitized, StringComparison.Ordinal);
        Assert.Contains("ENR-A1B2…", sanitized, StringComparison.Ordinal);
        Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(sanitized));
    }

    [Fact]
    public void AuditSecretRedactor_MaskTokenPreview_NeverReturnsFullSecret()
    {
        var raw = "ENR-99887766-11223344";
        var preview = AuditSecretRedactor.MaskTokenPreview(raw);

        Assert.Equal("ENR-9988…", preview);
        Assert.DoesNotContain(raw, preview, StringComparison.Ordinal);
        Assert.Equal("[redacted]", AuditSecretRedactor.MaskTokenPreview("short"));
        Assert.True(AuditSecretRedactor.ContainsSensitiveSecret(raw));
        Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(preview));
    }
}
