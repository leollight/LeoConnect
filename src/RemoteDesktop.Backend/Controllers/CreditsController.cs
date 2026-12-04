using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Credits;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/credits")]
[Authorize(Policy = "UserAuthenticated")]
public sealed class CreditsController : ControllerBase
{
    private readonly HostCreditService _creditService;

    public CreditsController(HostCreditService creditService)
    {
        _creditService = creditService;
    }

    [HttpGet("wallet")]
    public async Task<ActionResult<HostCreditWalletDto>> GetWallet(CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId) || userId == Guid.Empty)
            return Unauthorized();

        var wallet = await _creditService.GetWalletAsync(userId, cancellationToken);
        return Ok(wallet);
    }

    [HttpPost("redeem")]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<RedeemCreditCodeResponseDto>> RedeemCode(
        [FromBody] RedeemCreditCodeRequestDto request,
        CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId) || userId == Guid.Empty)
            return Unauthorized();

        if (request is null || string.IsNullOrWhiteSpace(request.Code))
            return BadRequest(new { error = "A credit redemption code is required." });

        var (statusCode, error, result) = await _creditService.RedeemCodeAsync(userId, request.Code, cancellationToken);
        if (result is null)
            return StatusCode(statusCode, new { error });

        return Ok(result);
    }

    [HttpGet("codes")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<IReadOnlyList<CreditCodeSummaryDto>>> ListCodes(CancellationToken cancellationToken)
    {
        var codes = await _creditService.ListCodesAsync(cancellationToken);
        return Ok(codes);
    }

    [HttpPost("codes")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<CreditCodeCreatedDto>> CreateCode(
        [FromBody] CreateCreditCodeRequestDto request,
        CancellationToken cancellationToken)
    {
        if (request is null || request.Credits is <= 0 or > 10_000)
            return BadRequest(new { error = "Credits must be between 1 and 10,000." });

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var adminUserId);
        var adminEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";

        var created = await _creditService.CreateRedemptionCodeAsync(request, adminUserId, adminEmail, cancellationToken);
        return Created(string.Empty, created);
    }

    [HttpPost("codes/{id:guid}/revoke")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<CreditCodeSummaryDto>> RevokeCode(Guid id, CancellationToken cancellationToken)
    {
        var adminEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var (statusCode, error, summary) = await _creditService.RevokeRedemptionCodeAsync(id, adminEmail, cancellationToken);
        if (summary is null)
            return StatusCode(statusCode, new { error });

        return Ok(summary);
    }
}
