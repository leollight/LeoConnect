using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Diagnostics;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/diagnostics")]
[Authorize]
public sealed class DiagnosticsController : ControllerBase
{
    private readonly ISystemDiagnosticsService _diagnosticsService;

    public DiagnosticsController(ISystemDiagnosticsService diagnosticsService)
    {
        _diagnosticsService = diagnosticsService;
    }

    [HttpPost("runs")]
    public ActionResult<DiagnosticRunDto> StartRun()
    {
        ApplyNoStoreHeaders();
        if (!TryGetCallerIdentity(out var callerId, out var email, out var isAdmin))
            return Unauthorized();

        var run = _diagnosticsService.StartRun(
            callerId,
            email,
            isAdmin,
            Request.Scheme,
            Request.Host.HasValue ? Request.Host.Value : string.Empty);

        return AcceptedAtAction(nameof(GetRun), new { runId = run.RunId }, run);
    }

    [HttpGet("runs/{runId:guid}")]
    public ActionResult<DiagnosticRunDto> GetRun(Guid runId)
    {
        ApplyNoStoreHeaders();
        if (!TryGetCallerIdentity(out var callerId, out _, out var isAdmin))
            return Unauthorized();

        var run = _diagnosticsService.GetRun(runId, callerId, isAdmin);
        if (run is null)
            return NotFound(new { error = "Diagnostic run was not found." });

        return Ok(run);
    }

    [HttpPost("runs/{runId:guid}/cancel")]
    public ActionResult<DiagnosticRunDto> CancelRun(Guid runId)
    {
        ApplyNoStoreHeaders();
        if (!TryGetCallerIdentity(out var callerId, out _, out var isAdmin))
            return Unauthorized();

        var run = _diagnosticsService.CancelRun(runId, callerId, isAdmin);
        if (run is null)
            return NotFound(new { error = "Diagnostic run was not found." });

        return Ok(run);
    }

    private bool TryGetCallerIdentity(out Guid callerId, out string email, out bool isAdmin)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        email = User.FindFirst(ClaimTypes.Email)?.Value ?? User.FindFirst("email")?.Value ?? "unknown";
        isAdmin = User.IsInRole(AppRoles.Administrator);
        return Guid.TryParse(userIdStr, out callerId) && callerId != Guid.Empty;
    }

    private void ApplyNoStoreHeaders()
    {
        Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        Response.Headers.Pragma = "no-cache";
    }
}
