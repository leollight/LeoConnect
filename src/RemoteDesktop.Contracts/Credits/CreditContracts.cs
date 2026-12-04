using System.Text.Json.Serialization;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;

namespace RemoteDesktop.Contracts.Credits;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum HostCreditTransactionType
{
    ActivationAllocation = 0,
    AdminIssuance = 1,
    CodeRedemption = 2,
    ConnectionConsumption = 3
}

public sealed record HostCreditTransactionDto(
    Guid Id,
    Guid UserId,
    int Delta,
    int BalanceAfter,
    HostCreditTransactionType TransactionType,
    string Reason,
    string ActorEmail,
    Guid? SessionId,
    Guid? HostDeviceId,
    Guid? CreditCodeId,
    DateTimeOffset CreatedAt);

public sealed record HostCreditWalletDto(
    Guid UserId,
    int Balance,
    IReadOnlyList<HostCreditTransactionDto> Transactions);

public sealed record IssueHostCreditsRequestDto(
    int Credits,
    string Reason);

public sealed record IssueHostCreditsResponseDto(
    Guid UserId,
    int CreditsIssued,
    int NewBalance,
    bool EmailNotificationSent,
    HostCreditTransactionDto Transaction);

public sealed record CreateCreditCodeRequestDto(
    int Credits,
    int ExpiresInHours = 168,
    string? Note = null);

public sealed record CreditCodeSummaryDto(
    Guid Id,
    string CodePreview,
    int Credits,
    string IssuedByEmail,
    string? Note,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? RevokedAt,
    DateTimeOffset? RedeemedAt,
    string? RedeemedByEmail,
    bool IsActive);

public sealed record CreditCodeCreatedDto(
    CreditCodeSummaryDto Code,
    string RawCode);

public sealed record RedeemCreditCodeRequestDto(string Code);

public sealed record RedeemCreditCodeResponseDto(
    int CreditsAdded,
    int NewBalance,
    HostCreditTransactionDto Transaction);

public sealed record ControllerAccountDetailDto(
    UserDto Account,
    DateTimeOffset? ActivatedAt,
    string? ActivatedViaKeyPreview,
    int HostCreditBalance,
    IReadOnlyList<DeviceDto> Hosts,
    IReadOnlyList<HostCreditTransactionDto> CreditHistory);
