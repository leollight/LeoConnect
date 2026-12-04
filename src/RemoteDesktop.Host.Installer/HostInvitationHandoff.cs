using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Security;

namespace RemoteDesktop.Host.Installer;

public sealed record HostPackageVerificationResult(
    bool IsValid,
    string PlainEnglishError,
    HostPackageManifestDto? Manifest);

public sealed record HostHandoffValidationResult(
    bool IsValid,
    string PlainEnglishError,
    HostInvitationHandoffFileDto? Handoff,
    HostPackageManifestDto? Manifest,
    InvitationResolutionDto? ServerResolution);

public sealed record HostConsentSummary(
    string Headline,
    string InvitedBySummary,
    string WhatWillBeInstalled,
    IReadOnlyList<string> Capabilities,
    string HowToStopAndUninstall);

public static class HostPackageVerifier
{
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static HostPackageVerificationResult VerifyPackageDirectory(
        string packageRootDirectory,
        IAuthenticodeVerifier? authenticodeVerifier = null,
        bool requireManifest = true)
    {
        if (string.IsNullOrWhiteSpace(packageRootDirectory) || !Directory.Exists(packageRootDirectory))
        {
            return new HostPackageVerificationResult(
                false,
                "The extracted installer folder is missing.",
                null);
        }

        var fullRoot = GetCanonicalDirectoryRoot(packageRootDirectory);
        if (string.IsNullOrWhiteSpace(fullRoot) || HasReparsePointInHierarchy(fullRoot, fullRoot))
        {
            return new HostPackageVerificationResult(
                false,
                "The extracted installer folder path is invalid.",
                null);
        }

        var manifestPath = Path.Combine(fullRoot, "host-package-manifest.json");
        if (!File.Exists(manifestPath))
        {
            return requireManifest
                ? new HostPackageVerificationResult(false, "This download is missing its security verification manifest (host-package-manifest.json).", null)
                : new HostPackageVerificationResult(true, string.Empty, null);
        }

        HostPackageManifestDto? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<HostPackageManifestDto>(File.ReadAllText(manifestPath), WebJsonOptions);
        }
        catch
        {
            return new HostPackageVerificationResult(false, "The installer security manifest could not be read.", null);
        }

        if (manifest is null
            || string.IsNullOrWhiteSpace(manifest.Version)
            || manifest.Files is null
            || manifest.Files.Count == 0)
        {
            return new HostPackageVerificationResult(false, "The installer security manifest contains no verifiable files.", null);
        }

        var verifier = authenticodeVerifier ?? WindowsAuthenticodeVerifier.Instance;
        var seenRelativePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenCanonicalPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in manifest.Files)
        {
            if (entry is null)
            {
                return new HostPackageVerificationResult(
                    false,
                    "The installer security manifest contains an empty file entry.",
                    manifest);
            }

            if (!TryResolveContainedManifestPath(fullRoot, entry.RelativePath, out var fullPath, out var normalizedRel, out var pathError))
            {
                return new HostPackageVerificationResult(
                    false,
                    $"The installer security manifest contains an unsafe or invalid path ('{entry.RelativePath}'): {pathError}",
                    manifest);
            }

            if (!seenRelativePaths.Add(normalizedRel) || !seenCanonicalPaths.Add(fullPath))
            {
                return new HostPackageVerificationResult(
                    false,
                    $"The installer security manifest contains duplicate or ambiguous file entries for '{entry.RelativePath}'.",
                    manifest);
            }

            if (!File.Exists(fullPath))
            {
                return new HostPackageVerificationResult(
                    false,
                    $"A required setup file ('{entry.RelativePath}') is missing. Please re-download from your invitation link.",
                    manifest);
            }

            if (string.IsNullOrWhiteSpace(entry.Sha256) || !IsHexSha256(entry.Sha256.Trim()))
            {
                return new HostPackageVerificationResult(
                    false,
                    $"The setup file '{entry.RelativePath}' has an invalid SHA-256 manifest digest.",
                    manifest);
            }

            if (entry.SizeBytes < 0)
            {
                return new HostPackageVerificationResult(
                    false,
                    $"The setup file '{entry.RelativePath}' has a negative manifest file size.",
                    manifest);
            }

            string actualSha;
            long actualLength;
            using (var fs = File.OpenRead(fullPath))
            {
                actualLength = fs.Length;
                actualSha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            }

            var expectedSha = entry.Sha256.Trim().ToLowerInvariant();
            if (actualSha.Length != expectedSha.Length
                || !CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(actualSha),
                    Encoding.ASCII.GetBytes(expectedSha)))
            {
                return new HostPackageVerificationResult(
                    false,
                    $"The setup file '{entry.RelativePath}' failed its SHA-256 integrity check. Do not run modified installers; download a fresh copy from your invitation link.",
                    manifest);
            }

            if (actualLength != entry.SizeBytes)
            {
                return new HostPackageVerificationResult(
                    false,
                    $"The setup file '{entry.RelativePath}' failed its manifest file-size verification.",
                    manifest);
            }

            if (manifest.RequireAuthenticodeSignature && fullPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                var sig = verifier.VerifyFile(fullPath);
                var sigPolicy = new AuthenticodePolicy(
                    RequireSignature: true,
                    RequireTimestamp: manifest.RequireTimestamp,
                    ExpectedSignerSubject: manifest.ExpectedSignerSubject,
                    ExpectedSignerThumbprint: manifest.ExpectedSignerThumbprint);
                var (sigAllowed, sigFailure) = AuthenticodePolicyEvaluator.Evaluate(sig, sigPolicy);
                if (!sigAllowed)
                {
                    return new HostPackageVerificationResult(
                        false,
                        $"Digital signature verification failed for '{entry.RelativePath}': {sigFailure}",
                        manifest);
                }
            }
        }

        return new HostPackageVerificationResult(true, string.Empty, manifest);
    }

    private static string? GetCanonicalDirectoryRoot(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Any(char.IsControl))
            return null;

        try
        {
            var full = Path.GetFullPath(rawPath);
            var root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root))
                return null;
            return full.Length > root.Length
                ? full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                : full;
        }
        catch
        {
            return null;
        }
    }

    private static bool TryResolveContainedManifestPath(
        string canonicalRoot,
        string? rawRelativePath,
        out string fullTargetPath,
        out string normalizedRelativePath,
        out string error)
    {
        fullTargetPath = string.Empty;
        normalizedRelativePath = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(rawRelativePath))
        {
            error = "Path is empty.";
            return false;
        }

        if (!string.Equals(rawRelativePath, rawRelativePath.Trim(), StringComparison.Ordinal) || rawRelativePath.Any(char.IsControl))
        {
            error = "Path contains leading/trailing whitespace or control characters.";
            return false;
        }

        if (rawRelativePath.StartsWith('\\') || rawRelativePath.StartsWith('/'))
        {
            error = "Root-relative and UNC paths are rejected.";
            return false;
        }

        if (rawRelativePath.Contains(':') || Path.IsPathRooted(rawRelativePath))
        {
            error = "Drive-qualified, rooted, or alternate data stream paths are rejected.";
            return false;
        }

        var segments = rawRelativePath.Split(['\\', '/']);
        if (segments.Length == 0)
        {
            error = "Path has no segments.";
            return false;
        }

        foreach (var seg in segments)
        {
            if (string.IsNullOrWhiteSpace(seg) || seg is "." or ".." || seg.EndsWith('.') || seg.EndsWith(' '))
            {
                error = $"Disallowed or ambiguous path segment '{seg}'.";
                return false;
            }
        }

        normalizedRelativePath = string.Join('/', segments);
        var osRelative = string.Join(Path.DirectorySeparatorChar, segments);

        try
        {
            fullTargetPath = Path.GetFullPath(Path.Combine(canonicalRoot, osRelative));
        }
        catch
        {
            error = "Path cannot be canonicalized.";
            return false;
        }

        var rootPrefix = canonicalRoot.EndsWith(Path.DirectorySeparatorChar)
            ? canonicalRoot
            : canonicalRoot + Path.DirectorySeparatorChar;

        if (!fullTargetPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)
            || fullTargetPath.Length <= rootPrefix.Length)
        {
            error = "Path resolves outside the canonical package root.";
            return false;
        }

        if (HasReparsePointInHierarchy(canonicalRoot, fullTargetPath))
        {
            error = "Symlink or reparse point segments are not permitted.";
            return false;
        }

        return true;
    }

    private static bool HasReparsePointInHierarchy(string canonicalRoot, string fullTargetPath)
    {
        var cur = fullTargetPath;
        while (!string.IsNullOrEmpty(cur))
        {
            if (File.Exists(cur) || Directory.Exists(cur))
            {
                var attrs = File.GetAttributes(cur);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                    return true;
            }

            if (cur.Equals(canonicalRoot, StringComparison.OrdinalIgnoreCase))
                break;

            var parent = Path.GetDirectoryName(cur);
            if (string.IsNullOrEmpty(parent) || parent.Equals(cur, StringComparison.OrdinalIgnoreCase))
                break;
            cur = parent;
        }

        return false;
    }

    private static bool IsHexSha256(string hex) =>
        hex.Length == 64 && hex.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'));
}

public static class HostConsentSummaryBuilder
{
    public static HostConsentSummary Build(HostInvitationHandoffFileDto handoff, InvitationResolutionDto? serverResolution = null)
    {
        ArgumentNullException.ThrowIfNull(handoff);

        var org = string.IsNullOrWhiteSpace(serverResolution?.OrganisationName)
            ? handoff.OrganisationName
            : serverResolution!.OrganisationName;
        var rawController = string.IsNullOrWhiteSpace(serverResolution?.ControllerIdentity)
            ? handoff.ControllerIdentity
            : serverResolution!.ControllerIdentity;
        var controller = string.IsNullOrWhiteSpace(rawController) || rawController.Contains('@')
            ? "Leo Connect Support"
            : rawController.Trim();
        var perms = serverResolution?.GrantedPermissions ?? handoff.RequestedPermissions;
        var unattended = serverResolution?.RequestUnattendedAccess ?? handoff.RequestUnattendedAccess;

        var capabilities = new List<string>
        {
            perms.HasFlag(DevicePermission.ViewScreen)
                ? "View your screen when connected."
                : "Screen viewing is disabled.",
            (perms.HasFlag(DevicePermission.ControlMouse) || perms.HasFlag(DevicePermission.ControlKeyboard))
                ? "Control your mouse and keyboard when a session is active."
                : "Mouse and keyboard control are disabled (view-only).",
            perms.HasFlag(DevicePermission.ClipboardAccess)
                ? "Share clipboard text during an active session."
                : "Clipboard access is disabled.",
            perms.HasFlag(DevicePermission.FileTransfer)
                ? "Transfer files during an active session."
                : "File transfer is disabled.",
            perms.HasFlag(DevicePermission.AudioAccess)
                ? "Listen to your computer's playback audio."
                : "Computer playback audio is disabled.",
            "Microphone and camera stay blocked.",
            unattended
                ? "Permanent unattended Host registration (survives restarts and reconnects automatically after offline periods)."
                : "Attended access only."
        };

        var headline = $"Allow {org} to connect to this Windows computer?";
        var invitedBy = $"Invited by: {controller} ({org})";
        var whatInstalled = "If you agree, the standard universal Leo Connect Host application will be installed on this Windows PC and registered as a permanent background Windows service so authorised sessions can connect reliably.";
        var howToStop = "You remain in control: whenever someone is connected, a visible indicator shows 'Stop & Revoke', and you can uninstall anytime from Windows Settings → Apps → Installed apps.";

        return new HostConsentSummary(
            Headline: headline,
            InvitedBySummary: invitedBy,
            WhatWillBeInstalled: whatInstalled,
            Capabilities: capabilities,
            HowToStopAndUninstall: howToStop);
    }
}

public sealed class HostConsentDecisionController
{
    private readonly Func<InvitationLifecycleState, string?, CancellationToken, Task> _reportLifecycleAsync;

    public HostConsentDecisionController(Func<InvitationLifecycleState, string?, CancellationToken, Task> reportLifecycleAsync)
    {
        _reportLifecycleAsync = reportLifecycleAsync ?? throw new ArgumentNullException(nameof(reportLifecycleAsync));
    }

    public bool IsHandoffVerified { get; set; }
    public bool IsAgreementChecked { get; set; }
    public bool IsBusy { get; set; }
    public bool SystemChangesPerformed { get; set; }

    public bool CanProceedToInstall => IsHandoffVerified && IsAgreementChecked && !IsBusy;

    public async Task<string> DeclineConsentAsync(CancellationToken ct = default)
    {
        if (SystemChangesPerformed)
            return "Installation already started.";

        IsBusy = true;
        try
        {
            try
            {
                await _reportLifecycleAsync(InvitationLifecycleState.Failed, "Host declined consent prior to installation.", ct);
            }
            catch
            {
                // Best-effort status report; local refusal always succeeds cleanly.
            }

            return "No changes were made to your computer. You declined the invitation safely.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<string> CancelInstallationAsync(CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            try
            {
                await _reportLifecycleAsync(InvitationLifecycleState.Failed, "Host cancelled installation before system changes.", ct);
            }
            catch
            {
                // Best-effort status report.
            }

            return "Installation cancelled. No RemoteDesktop files or services were installed.";
        }
        finally
        {
            IsBusy = false;
        }
    }
}

public static class HostInvitationHandoffClient
{
    public const string DefaultHandoffFileName = "host-invitation.rdinvite";

    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static string? TryDiscoverHandoffFile(string? searchBaseDirectory = null)
    {
        var baseDir = string.IsNullOrWhiteSpace(searchBaseDirectory)
            ? AppContext.BaseDirectory
            : Path.GetFullPath(searchBaseDirectory);

        var direct = Path.Combine(baseDir, DefaultHandoffFileName);
        if (File.Exists(direct))
            return direct;

        var parent = Directory.GetParent(baseDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (parent is not null)
        {
            var sibling = Path.Combine(parent.FullName, DefaultHandoffFileName);
            if (File.Exists(sibling))
                return sibling;
        }

        return null;
    }

    public static bool TryParseInvitationUrl(
        string? rawInput,
        bool allowLoopbackHttp,
        out string backendBaseUrl,
        out string rawToken,
        out string plainEnglishError)
    {
        backendBaseUrl = string.Empty;
        rawToken = string.Empty;
        plainEnglishError = string.Empty;

        if (string.IsNullOrWhiteSpace(rawInput))
        {
            plainEnglishError = "Paste the full HTTPS invitation link sent by your Controller (for example https://your-server/invite/INV_...).";
            return false;
        }

        if (!Uri.TryCreate(rawInput.Trim(), UriKind.Absolute, out var uri))
        {
            plainEnglishError = "That does not look like a valid web link. Paste the complete link starting with https://.";
            return false;
        }

        var origin = uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        if (!TryValidateBackendUri(origin, allowLoopbackHttp, out _, out var uriError))
        {
            plainEnglishError = uriError;
            return false;
        }

        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        string? candidateToken = null;
        if (segments.Length >= 2 && string.Equals(segments[0], "invite", StringComparison.OrdinalIgnoreCase))
        {
            candidateToken = Uri.UnescapeDataString(segments[1]).Trim();
        }
        else if (HostWizardLauncher.TryParseInvitationLink(rawInput, out var parsedServer, out var parsedToken)
                 && !string.IsNullOrWhiteSpace(parsedServer)
                 && !string.IsNullOrWhiteSpace(parsedToken))
        {
            if (!TryValidateBackendUri(parsedServer, allowLoopbackHttp, out var parsedUri, out var parsedErr))
            {
                plainEnglishError = parsedErr;
                return false;
            }
            origin = parsedUri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
            candidateToken = parsedToken.Trim();
        }

        if (string.IsNullOrWhiteSpace(candidateToken)
            || candidateToken.Length < 12
            || InvitationHandoffTokenService.IsDownloadAuthorizationToken(candidateToken))
        {
            plainEnglishError = "This link does not contain a valid RemoteDesktop invitation token. Paste the full /invite/... link sent by your Controller.";
            return false;
        }

        backendBaseUrl = origin;
        rawToken = candidateToken;
        return true;
    }

    public static async Task<HostHandoffValidationResult> VerifyFromInvitationUrlAsync(
        string invitationUrl,
        string packageRootDirectory,
        HttpClient httpClient,
        IAuthenticodeVerifier? authenticodeVerifier = null,
        bool allowLoopbackHttp = true,
        bool requireManifest = true,
        CancellationToken cancellationToken = default)
    {
        if (!TryParseInvitationUrl(invitationUrl, allowLoopbackHttp, out var backendBaseUrl, out var rawToken, out var parseErr))
        {
            return new HostHandoffValidationResult(false, parseErr, null, null, null);
        }

        if (!TryValidateBackendUri(backendBaseUrl, allowLoopbackHttp, out var backendUri, out var uriErr))
        {
            return new HostHandoffValidationResult(false, uriErr, null, null, null);
        }

        var pkgVerify = HostPackageVerifier.VerifyPackageDirectory(packageRootDirectory, authenticodeVerifier, requireManifest);
        if (!pkgVerify.IsValid)
        {
            return new HostHandoffValidationResult(false, pkgVerify.PlainEnglishError, null, pkgVerify.Manifest, null);
        }

        try
        {
            using var verifyRes = await httpClient.PostAsJsonAsync(
                new Uri(backendUri, "/api/invitations/handoff/verify"),
                new InvitationHandoffVerifyRequestDto(rawToken),
                WebJsonOptions,
                cancellationToken);

            if (!verifyRes.IsSuccessStatusCode)
            {
                var body = await verifyRes.Content.ReadAsStringAsync(cancellationToken);
                return new HostHandoffValidationResult(
                    false,
                    $"This invitation link could not be verified ({(int)verifyRes.StatusCode}): {AuditSecretRedactor.Sanitize(body)}",
                    null,
                    pkgVerify.Manifest,
                    null);
            }

            var resolved = await verifyRes.Content.ReadFromJsonAsync<InvitationResolutionDto>(WebJsonOptions, cancellationToken);
            if (resolved is null)
            {
                return new HostHandoffValidationResult(
                    false,
                    "The server returned an empty invitation confirmation.",
                    null,
                    pkgVerify.Manifest,
                    null);
            }

            var now = DateTimeOffset.UtcNow;
            if (resolved.ExpiresAt <= now)
            {
                return new HostHandoffValidationResult(
                    false,
                    "This invitation link has expired. Ask the person inviting you to create a fresh invitation.",
                    null,
                    pkgVerify.Manifest,
                    resolved);
            }

            var handoff = new HostInvitationHandoffFileDto(
                resolved.InvitationId,
                backendBaseUrl,
                rawToken,
                resolved.OrganisationName,
                resolved.ControllerIdentity,
                resolved.TargetDeviceName,
                resolved.GrantedPermissions,
                resolved.RequestUnattendedAccess,
                resolved.ExpiresAt,
                now,
                resolved.ExpiresAt);

            try
            {
                await ReportLifecycleAsync(
                    httpClient,
                    backendBaseUrl,
                    rawToken,
                    InvitationLifecycleState.AwaitingHostConsent,
                    "Host installer verified invitation link and displayed consent screen.",
                    allowLoopbackHttp,
                    cancellationToken);
            }
            catch
            {
                // Best-effort lifecycle transition before consent.
            }

            return new HostHandoffValidationResult(true, string.Empty, handoff, pkgVerify.Manifest, resolved);
        }
        catch (Exception ex)
        {
            return new HostHandoffValidationResult(
                false,
                $"Could not contact the RemoteDesktop server to verify this invitation link: {AuditSecretRedactor.Sanitize(ex.Message)}",
                null,
                pkgVerify.Manifest,
                null);
        }
    }

    public static async Task<HostHandoffValidationResult> LoadAndVerifyAsync(
        string handoffFilePath,
        string packageRootDirectory,
        HttpClient httpClient,
        IAuthenticodeVerifier? authenticodeVerifier = null,
        bool allowLoopbackHttp = true,
        bool requireManifest = true,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(handoffFilePath) || !File.Exists(handoffFilePath))
        {
            return new HostHandoffValidationResult(
                false,
                "Please open the invitation link sent to you and click Download for Windows so this installer connects automatically.",
                null,
                null,
                null);
        }

        HostInvitationHandoffFileDto? handoff;
        try
        {
            handoff = JsonSerializer.Deserialize<HostInvitationHandoffFileDto>(
                await File.ReadAllTextAsync(handoffFilePath, cancellationToken),
                WebJsonOptions);
        }
        catch
        {
            return new HostHandoffValidationResult(
                false,
                "The downloaded invitation file is incomplete or corrupted. Download a fresh copy from your invitation link.",
                null,
                null,
                null);
        }

        if (handoff is null
            || string.IsNullOrWhiteSpace(handoff.BackendBaseUrl)
            || string.IsNullOrWhiteSpace(handoff.EnrolmentToken))
        {
            return new HostHandoffValidationResult(
                false,
                "This invitation package does not contain valid setup details.",
                null,
                null,
                null);
        }

        if (!TryValidateBackendUri(handoff.BackendBaseUrl, allowLoopbackHttp, out var backendUri, out var uriErr))
        {
            return new HostHandoffValidationResult(false, uriErr, handoff, null, null);
        }

        var now = DateTimeOffset.UtcNow;
        if (handoff.HandoffExpiresAtUtc <= now || handoff.InvitationExpiresAtUtc <= now)
        {
            return new HostHandoffValidationResult(
                false,
                "This downloaded setup package has expired. Open your invitation link again and download a fresh copy.",
                handoff,
                null,
                null);
        }

        var pkgVerify = HostPackageVerifier.VerifyPackageDirectory(packageRootDirectory, authenticodeVerifier, requireManifest);
        if (!pkgVerify.IsValid)
        {
            return new HostHandoffValidationResult(false, pkgVerify.PlainEnglishError, handoff, pkgVerify.Manifest, null);
        }

        try
        {
            using var verifyRes = await httpClient.PostAsJsonAsync(
                new Uri(backendUri, "/api/invitations/handoff/verify"),
                new InvitationHandoffVerifyRequestDto(handoff.EnrolmentToken),
                WebJsonOptions,
                cancellationToken);

            if (!verifyRes.IsSuccessStatusCode)
            {
                var body = await verifyRes.Content.ReadAsStringAsync(cancellationToken);
                return new HostHandoffValidationResult(
                    false,
                    $"This invitation is no longer active ({(int)verifyRes.StatusCode}): {AuditSecretRedactor.Sanitize(body)}",
                    handoff,
                    pkgVerify.Manifest,
                    null);
            }

            var resolved = await verifyRes.Content.ReadFromJsonAsync<InvitationResolutionDto>(WebJsonOptions, cancellationToken);
            if (resolved is null)
            {
                return new HostHandoffValidationResult(
                    false,
                    "The server returned an empty invitation confirmation.",
                    handoff,
                    pkgVerify.Manifest,
                    null);
            }

            await ReportLifecycleAsync(
                httpClient,
                handoff.BackendBaseUrl,
                handoff.EnrolmentToken,
                InvitationLifecycleState.AwaitingHostConsent,
                null,
                allowLoopbackHttp,
                cancellationToken);

            return new HostHandoffValidationResult(true, string.Empty, handoff, pkgVerify.Manifest, resolved);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return new HostHandoffValidationResult(
                false,
                "Could not reach the RemoteDesktop server right now to confirm this invitation. Check your internet connection and try again.",
                handoff,
                pkgVerify.Manifest,
                null);
        }
    }

    public static async Task ReportLifecycleAsync(
        HttpClient httpClient,
        string backendBaseUrl,
        string rawToken,
        InvitationLifecycleState state,
        string? reason,
        bool allowLoopbackHttp = true,
        CancellationToken cancellationToken = default)
    {
        if (!TryValidateBackendUri(backendBaseUrl, allowLoopbackHttp, out var backendUri, out _))
            return;

        using var res = await httpClient.PostAsJsonAsync(
            new Uri(backendUri, "/api/invitations/lifecycle"),
            new InvitationLifecycleReportDto(rawToken, state, reason),
            WebJsonOptions,
            cancellationToken);
        _ = res.IsSuccessStatusCode;
    }

    private static bool TryValidateBackendUri(string rawUrl, bool allowLoopbackHttp, out Uri uri, out string error)
    {
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var parsed) || parsed is null)
        {
            uri = null!;
            error = "The invitation server address is invalid.";
            return false;
        }

        if (parsed.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            uri = parsed;
            error = string.Empty;
            return true;
        }

        if (allowLoopbackHttp
            && parsed.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            && parsed.IsLoopback)
        {
            uri = parsed;
            error = string.Empty;
            return true;
        }

        uri = null!;
        error = "For your security, invitations require an HTTPS server connection.";
        return false;
    }
}
