using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
public sealed class ControllerDistributionController : ControllerBase
{
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly ApplicationDbContext _db;
    private readonly IHostEnvironment _environment;
    private readonly IConfiguration _configuration;
    private readonly IAuthenticodeVerifier _authenticodeVerifier = WindowsAuthenticodeVerifier.Instance;

    public ControllerDistributionController(
        ApplicationDbContext db,
        IHostEnvironment environment,
        IConfiguration configuration)
    {
        _db = db;
        _environment = environment;
        _configuration = configuration;
    }

    [HttpGet("download/controller")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public IActionResult OpenControllerDownloadPage()
    {
        ApplyPublicDownloadHeaders(Response);

        var controllerDir = ResolveControllerPackageDirectory();
        var packageValid = ValidateStagedControllerManifest(controllerDir, out var manifest, out var packageError);

        var version = WebUtility.HtmlEncode(manifest?.Version ?? _configuration["Branding:ControllerVersion"] ?? "1.1.0-universal");
        var minBuild = WebUtility.HtmlEncode(manifest?.MinimumOsBuild ?? "17763");
        var pkgSha = WebUtility.HtmlEncode(manifest?.PackageSha256 ?? "Verified per file in manifest");
        var sigBadge = manifest?.RequireAuthenticodeSignature == true
            ? "Authenticode Signature Verified"
            : "Development Build / Unsigned (SmartScreen warning expected until commercial signing)";

        var actionHtml = packageValid
            ? @"<form method=""post"" action=""/api/downloads/controller/package"">
                    <button type=""submit"" class=""btn"">Download Leo Connect Controller for Windows</button>
                </form>
                <p class=""meta"">Verify integrity via <code>GET /api/downloads/controller/manifest</code>. Downloading does <strong>not</strong> grant platform access.</p>"
            : $@"<div class=""warn"">Leo Connect Controller setup package is not currently staged: {WebUtility.HtmlEncode(packageError)}</div>";

        var html = $@"<!DOCTYPE html>
<html lang=""en"">
<head>
<meta charset=""utf-8""/>
<meta name=""viewport"" content=""width=device-width, initial-scale=1""/>
<title>Download RemoteDesktop Controller — Windows</title>
<style>
body {{ font-family: 'Segoe UI Variable Text', 'Segoe UI', system-ui, sans-serif; background: #f3f6fa; color: #0f172a; margin: 0; padding: 28px 16px; }}
.card {{ max-width: 680px; margin: 20px auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 30px; box-shadow: 0 10px 28px rgba(15,23,42,.07); }}
h1 {{ margin: 0 0 8px; font-size: 24px; }}
.sub {{ color: #475569; margin: 0 0 20px; line-height: 1.5; }}
.box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; margin-bottom: 16px; }}
.box h2 {{ margin: 0 0 8px; font-size: 15px; }}
ul {{ margin: 6px 0 0; padding-left: 20px; line-height: 1.65; color: #334155; }}
.btn {{ display: inline-block; background: #0067c0; color: #fff; border: none; border-radius: 8px; padding: 14px 26px; font-size: 16px; font-weight: 600; cursor: pointer; }}
.btn:hover {{ background: #005a9e; }}
.badge {{ display: inline-block; background: #eff6ff; color: #1e40af; border: 1px solid #bfdbfe; border-radius: 999px; padding: 4px 12px; font-size: 12px; font-weight: 600; margin-bottom: 14px; }}
.meta {{ font-size: 13px; color: #475569; margin-top: 10px; }}
.warn {{ background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 12px; border-radius: 8px; }}
</style>
</head>
<body>
<div class=""card"">
  <div class=""badge"">Windows Controller Download · v{version} · {WebUtility.HtmlEncode(sigBadge)}</div>
  <h1>Download RemoteDesktop Controller</h1>
  <p class=""sub"">General Windows Controller software for the platform Administrator and authorised Controllers. This download is independent of any Host invitation and contains zero Host invitation tokens or credentials.</p>

  <div class=""box"">
    <h2>Minimum Requirements</h2>
    <ul>
      <li>64-bit Windows 10 (build {minBuild}+ LTSC / 22H2) or Windows 11 (x64)</li>
      <li>Windows Defender Firewall may remain enabled (outbound HTTPS/WSS/TURN only)</li>
      <li>Package Verification Hash: <code>{pkgSha}</code></li>
    </ul>
  </div>

  <div class=""box"">
    <h2>Installation &amp; Activation Steps</h2>
    <ul>
      <li>Extract the downloaded ZIP archive and run <strong>RemoteDesktop.Controller.Installer.exe</strong>.</li>
      <li>Downloading or installing the Controller does <strong>not</strong> grant access to any computer.</li>
      <li>On first launch, activate your account using the <strong>Administrator-issued activation key</strong> or sign in with your organisation credentials.</li>
    </ul>
  </div>

  {actionHtml}
</div>
</body>
</html>";

        return Content(html, "text/html; charset=utf-8");
    }

    [HttpGet("api/downloads/controller/manifest")]
    [AllowAnonymous]
    public ActionResult<ControllerPackageManifestDto> GetControllerManifest()
    {
        ApplyPublicDownloadHeaders(Response);
        var controllerDir = ResolveControllerPackageDirectory();
        if (!ValidateStagedControllerManifest(controllerDir, out var manifest, out var error) || manifest is null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = string.IsNullOrWhiteSpace(error) ? "Controller package manifest is unavailable." : error });
        }

        return Ok(manifest);
    }

    [HttpGet("api/downloads/controller/package")]
    [HttpPost("api/downloads/controller/package")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public async Task<IActionResult> DownloadControllerPackage(CancellationToken cancellationToken)
    {
        ApplyPublicDownloadHeaders(Response);

        var controllerDir = ResolveControllerPackageDirectory();
        if (!ValidateStagedControllerManifest(controllerDir, out var manifest, out var manifestError))
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = manifestError });
        }

        await using var zipMs = new MemoryStream();
        using (var archive = new ZipArchive(zipMs, ZipArchiveMode.Create, leaveOpen: true))
        {
            var readmeEntry = archive.CreateEntry("README-CONTROLLER-SETUP.txt", CompressionLevel.Optimal);
            await using (var writer = new StreamWriter(readmeEntry.Open(), Encoding.UTF8))
            {
                await writer.WriteAsync(BuildControllerReadme(manifest?.Version ?? "1.0.0-stage2g1.5"));
            }

            if (Directory.Exists(controllerDir))
            {
                foreach (var file in Directory.EnumerateFiles(controllerDir, "*", SearchOption.AllDirectories))
                {
                    var fileName = Path.GetFileName(file);
                    // Strictly forbid any Host invitation, key, or secret artifact inside Controller download.
                    if (fileName.EndsWith(".key", StringComparison.OrdinalIgnoreCase)
                        || fileName.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase)
                        || fileName.EndsWith(".rdinvite", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var relPath = Path.GetRelativePath(controllerDir, file).Replace('\\', '/');
                    var entry = archive.CreateEntry(relPath, CompressionLevel.Optimal);
                    await using var es = entry.Open();
                    await using var fs = System.IO.File.OpenRead(file);
                    await fs.CopyToAsync(es, cancellationToken);
                }
            }
        }

        // Audit package download without secrets or client IP disclosure.
        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ControllerPackageDownloaded",
            ActorEmail = "public-controller-download",
            Summary = $"Downloaded standalone Windows Controller setup package{(manifest is not null ? $" (v{manifest.Version})" : string.Empty)}.",
            OccurredAt = DateTimeOffset.UtcNow
        });
        await _db.SaveChangesAsync(cancellationToken);

        return File(zipMs.ToArray(), "application/zip", "RemoteDesktop-Controller-Setup.zip");
    }

    private string ResolveControllerPackageDirectory()
    {
        var configured = _configuration["ControllerPackage:Directory"];
        if (!string.IsNullOrWhiteSpace(configured))
            return Path.GetFullPath(configured);

        return Path.Combine(_environment.ContentRootPath, "App_Data", "ControllerPackage");
    }

    private bool ValidateStagedControllerManifest(
        string controllerDir,
        out ControllerPackageManifestDto? manifest,
        out string errorMessage)
    {
        manifest = null;
        var requireStaged = _configuration.GetValue("ControllerPackage:RequireStagedBinaries", false);
        var manifestPath = Path.Combine(controllerDir, "controller-package-manifest.json");
        var hasSetupExe = System.IO.File.Exists(Path.Combine(controllerDir, "LeoConnect.Controller.Installer.exe"))
            || System.IO.File.Exists(Path.Combine(controllerDir, "RemoteDesktop.Controller.Installer.exe"));

        if (!Directory.Exists(controllerDir) || (!hasSetupExe && !System.IO.File.Exists(manifestPath)))
        {
            if (requireStaged)
            {
                errorMessage = "The Controller installer package has not been staged on this server yet.";
                return false;
            }

            errorMessage = string.Empty;
            return true;
        }

        if (!System.IO.File.Exists(manifestPath))
        {
            errorMessage = "The staged Controller package is missing controller-package-manifest.json.";
            return false;
        }

        try
        {
            manifest = JsonSerializer.Deserialize<ControllerPackageManifestDto>(System.IO.File.ReadAllText(manifestPath), WebJsonOptions);
        }
        catch
        {
            errorMessage = "The Controller package manifest is malformed.";
            return false;
        }

        if (manifest is null || manifest.Files is null || manifest.Files.Count == 0)
        {
            errorMessage = "The Controller package manifest contains no verifiable files.";
            return false;
        }

        var fullRoot = Path.GetFullPath(controllerDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var rootPrefix = fullRoot + Path.DirectorySeparatorChar;
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in manifest.Files)
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.RelativePath) || entry.RelativePath.Contains(':')
                || entry.RelativePath.StartsWith('\\') || entry.RelativePath.StartsWith('/'))
            {
                errorMessage = $"Controller manifest contains an invalid path '{entry?.RelativePath}'.";
                return false;
            }

            var segments = entry.RelativePath.Split(['\\', '/']);
            if (segments.Any(s => string.IsNullOrWhiteSpace(s) || s is "." or ".."))
            {
                errorMessage = $"Controller manifest contains disallowed traversal in '{entry.RelativePath}'.";
                return false;
            }

            var full = Path.GetFullPath(Path.Combine(fullRoot, Path.Combine(segments)));
            if (!full.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)
                || !seenPaths.Add(full)
                || !System.IO.File.Exists(full))
            {
                errorMessage = $"Required Controller component '{entry.RelativePath}' is missing or duplicated.";
                return false;
            }

            string actualHash;
            using (var fs = System.IO.File.OpenRead(full))
            {
                actualHash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            }

            var expected = entry.Sha256.Trim().ToLowerInvariant();
            if (actualHash.Length != expected.Length
                || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(actualHash), Encoding.ASCII.GetBytes(expected)))
            {
                errorMessage = $"Controller integrity check failed for '{entry.RelativePath}' (SHA-256 mismatch).";
                return false;
            }

            if (manifest.RequireAuthenticodeSignature && full.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                var sig = _authenticodeVerifier.VerifyFile(full);
                var sigPolicy = new AuthenticodePolicy(
                    RequireSignature: true,
                    RequireTimestamp: manifest.RequireTimestamp,
                    ExpectedSignerSubject: manifest.ExpectedSignerSubject,
                    ExpectedSignerThumbprint: manifest.ExpectedSignerThumbprint);
                var (sigAllowed, sigFailure) = AuthenticodePolicyEvaluator.Evaluate(sig, sigPolicy);
                if (!sigAllowed)
                {
                    errorMessage = $"Controller executable '{entry.RelativePath}' failed signature policy: {sigFailure}";
                    return false;
                }
            }
        }

        errorMessage = string.Empty;
        return true;
    }

    private static void ApplyPublicDownloadHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        response.Headers.Pragma = "no-cache";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'";
    }

    private static string BuildControllerReadme(string version) =>
$@"RemoteDesktop Windows Controller ({version})
==========================================
1. Extract all files to a folder.
2. Run RemoteDesktop.Controller.Installer.exe to install the Controller app.
3. Open RemoteDesktop Controller and enter:
   - Your RemoteDesktop Server URL
   - Activate your account using an Administrator-issued Activation Key (ACT_...)
     OR sign in with your existing Administrator / Controller credentials.
4. Downloading this Controller never grants Host access automatically.
";

    // =========================================================================
    // UNIVERSAL STANDARD HOST DOWNLOAD (ONE STANDARD HOST APPLICATION ONLY)
    // =========================================================================

    [HttpGet("download/host")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public IActionResult OpenUniversalHostDownloadPage()
    {
        ApplyPublicDownloadHeaders(Response);

        var hostDir = ResolveHostPackageDirectory();
        var packageValid = ValidateStagedHostManifest(hostDir, out var manifest, out var packageError);
        var version = WebUtility.HtmlEncode(manifest?.Version ?? _configuration["Branding:HostVersion"] ?? "1.1.0-universal");
        var sigBadge = manifest?.RequireAuthenticodeSignature == true
            ? "Authenticode Signature Verified"
            : "Development Pilot / Unsigned Build";

        var actionHtml = packageValid
            ? @"<form method=""post"" action=""/api/downloads/host/package"">
                    <button type=""submit"" class=""btn"">Download Universal Leo Connect Host for Windows</button>
                </form>
                <p class=""meta"">Verify integrity via <code>GET /api/downloads/host/manifest</code>. One standard Host application handles all authorised invitations.</p>"
            : $@"<div class=""warn"">Standard Host setup package is not currently staged: {WebUtility.HtmlEncode(packageError)}</div>";

        var html = $@"<!DOCTYPE html>
<html lang=""en"">
<head>
<meta charset=""utf-8""/>
<meta name=""viewport"" content=""width=device-width, initial-scale=1""/>
<title>Download Universal Host — Leo Connect</title>
<style>
body {{ font-family: 'Segoe UI Variable Text', 'Segoe UI', system-ui, sans-serif; background: #f3f6fa; color: #0f172a; margin: 0; padding: 28px 16px; }}
.card {{ max-width: 680px; margin: 20px auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 30px; box-shadow: 0 10px 28px rgba(15,23,42,.07); }}
h1 {{ margin: 0 0 8px; font-size: 24px; }}
.sub {{ color: #475569; margin: 0 0 20px; line-height: 1.5; }}
.box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; margin-bottom: 16px; }}
.box h2 {{ margin: 0 0 8px; font-size: 15px; }}
ul {{ margin: 6px 0 0; padding-left: 20px; line-height: 1.65; color: #334155; }}
.btn {{ display: inline-block; background: #0067c0; color: #fff; border: none; border-radius: 8px; padding: 14px 26px; font-size: 16px; font-weight: 600; cursor: pointer; }}
.badge {{ display: inline-block; background: #eff6ff; color: #1e40af; border: 1px solid #bfdbfe; border-radius: 999px; padding: 4px 12px; font-size: 12px; font-weight: 600; margin-bottom: 14px; }}
.meta {{ font-size: 13px; color: #475569; margin-top: 10px; }}
.warn {{ background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 12px; border-radius: 8px; }}
</style>
</head>
<body>
<div class=""card"">
  <div class=""badge"">Universal Windows Host · v{version} · {WebUtility.HtmlEncode(sigBadge)}</div>
  <h1>Download Universal Host Application</h1>
  <p class=""sub"">One standard Windows Host installer for all computers and invitations. Install once, then paste or open any authorised invitation link without downloading a different executable.</p>
  <div class=""box"">
    <h2>How It Works</h2>
    <ul>
      <li>Install the standard Leo Connect Host once on the computer to be accessed.</li>
      <li>Paste or open the unique invitation link sent by your Administrator or Controller.</li>
      <li>Review requested permissions explicitly and accept or decline at any time.</li>
      <li>Your machine retains its permanent registration across restarts and automatically reconnects when online.</li>
    </ul>
  </div>
  {actionHtml}
</div>
</body>
</html>";

        return Content(html, "text/html; charset=utf-8");
    }

    [HttpGet("api/downloads/host/manifest")]
    [AllowAnonymous]
    public ActionResult<HostPackageManifestDto> GetUniversalHostManifest()
    {
        ApplyPublicDownloadHeaders(Response);
        var hostDir = ResolveHostPackageDirectory();
        if (!ValidateStagedHostManifest(hostDir, out var manifest, out var error) || manifest is null)
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = string.IsNullOrWhiteSpace(error) ? "Standard Host manifest is unavailable." : error });
        return Ok(manifest);
    }

    [HttpGet("api/downloads/host/package")]
    [HttpPost("api/downloads/host/package")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public async Task<IActionResult> DownloadUniversalHostPackage(CancellationToken cancellationToken)
    {
        ApplyPublicDownloadHeaders(Response);
        var hostDir = ResolveHostPackageDirectory();
        if (!ValidateStagedHostManifest(hostDir, out var manifest, out var error))
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error });

        await using var zipMs = new MemoryStream();
        using (var archive = new ZipArchive(zipMs, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var file in Directory.EnumerateFiles(hostDir, "*", SearchOption.AllDirectories))
            {
                var name = Path.GetFileName(file);
                if (name.EndsWith(".rdinvite", StringComparison.OrdinalIgnoreCase)
                    || name.EndsWith(".key", StringComparison.OrdinalIgnoreCase)
                    || name.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var rel = Path.GetRelativePath(hostDir, file).Replace('\\', '/');
                var entry = archive.CreateEntry(rel, CompressionLevel.Optimal);
                await using var dst = entry.Open();
                await using var src = System.IO.File.OpenRead(file);
                await src.CopyToAsync(dst, cancellationToken);
            }
        }

        zipMs.Position = 0;
        return File(zipMs.ToArray(), "application/zip", "LeoConnect-Universal-Host-Windows.zip");
    }

    private string ResolveHostPackageDirectory()
    {
        var configured = _configuration["HostInstaller:Directory"]
            ?? Environment.GetEnvironmentVariable("HOST_INSTALLER_PACKAGE_DIR");
        if (!string.IsNullOrWhiteSpace(configured))
            return Path.GetFullPath(configured.Trim());
        return Path.Combine(_environment.ContentRootPath, "App_Data", "HostInstaller");
    }

    private bool ValidateStagedHostManifest(string hostDir, out HostPackageManifestDto? manifest, out string errorMessage)
    {
        manifest = null;
        if (!Directory.Exists(hostDir))
        {
            errorMessage = "Universal Host installer directory is not staged on the server.";
            return false;
        }

        var manifestPath = Path.Combine(hostDir, "host-package-manifest.json");
        if (!System.IO.File.Exists(manifestPath))
        {
            errorMessage = "host-package-manifest.json is missing from the staged Universal Host package.";
            return false;
        }

        try
        {
            manifest = JsonSerializer.Deserialize<HostPackageManifestDto>(System.IO.File.ReadAllText(manifestPath), WebJsonOptions);
        }
        catch
        {
            errorMessage = "host-package-manifest.json is malformed.";
            return false;
        }

        if (manifest is null || manifest.Files is null || manifest.Files.Count == 0)
        {
            errorMessage = "host-package-manifest.json lists no verifiable files.";
            return false;
        }

        var fullRoot = Path.GetFullPath(hostDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var rootPrefix = fullRoot + Path.DirectorySeparatorChar;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in manifest.Files)
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.RelativePath) || entry.RelativePath.Contains(':')
                || entry.RelativePath.StartsWith('\\') || entry.RelativePath.StartsWith('/'))
            {
                errorMessage = $"Host manifest contains an invalid path '{entry?.RelativePath}'.";
                return false;
            }

            var segments = entry.RelativePath.Split(['\\', '/']);
            if (segments.Any(s => string.IsNullOrWhiteSpace(s) || s is "." or ".."))
            {
                errorMessage = $"Host manifest contains disallowed traversal in '{entry.RelativePath}'.";
                return false;
            }

            var full = Path.GetFullPath(Path.Combine(fullRoot, Path.Combine(segments)));
            if (!full.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)
                || !seen.Add(full)
                || !System.IO.File.Exists(full))
            {
                errorMessage = $"Required Universal Host component '{entry.RelativePath}' is missing or duplicated.";
                return false;
            }

            using var fs = System.IO.File.OpenRead(full);
            var actualHash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            var expected = entry.Sha256.Trim().ToLowerInvariant();
            if (actualHash.Length != expected.Length
                || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(actualHash), Encoding.ASCII.GetBytes(expected)))
            {
                errorMessage = $"Universal Host integrity check failed for '{entry.RelativePath}'.";
                return false;
            }
        }

        errorMessage = string.Empty;
        return true;
    }
}
