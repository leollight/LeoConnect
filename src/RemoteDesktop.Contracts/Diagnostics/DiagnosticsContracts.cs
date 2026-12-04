namespace RemoteDesktop.Contracts.Diagnostics;

public enum LiveConnectionState
{
    Unknown = 0,
    Connected = 1,
    Connecting = 2,
    Disconnected = 3,
    ServerUnavailable = 4,
    NetworkUnavailable = 5,
    AccessRevoked = 6
}

public sealed record LiveConnectionStatusDto(
    string Status,
    bool Ready,
    bool DatabaseConnected,
    DateTimeOffset ServerTimeUtc,
    string ServiceVersion,
    string Environment,
    string ControllerTrustStatus,
    bool ControllerOwnershipConflict,
    string? RevocationReason,
    bool UserDisabled,
    int ActiveSessionsCount,
    IReadOnlyList<string> Warnings);

public enum DiagnosticCheckStatus
{
    Pending = 0,
    Running = 1,
    Passed = 2,
    Warning = 3,
    Failed = 4,
    Skipped = 5,
    TimedOut = 6,
    UnableToPerform = 7
}

public enum DiagnosticRunStatus
{
    Running = 0,
    Completed = 1,
    CompletedWithWarnings = 2,
    Failed = 3,
    Cancelled = 4
}

public sealed record DiagnosticCheckResultDto(
    string Key,
    string Name,
    string Category,
    string AffectedService,
    DiagnosticCheckStatus Status,
    string Summary,
    string? Detail,
    string? Remediation,
    long? DurationMs,
    DateTimeOffset? StartedAtUtc,
    DateTimeOffset? CompletedAtUtc);

public sealed record DiagnosticRunDto(
    Guid RunId,
    DiagnosticRunStatus Status,
    string Scope,
    string RequestedByEmail,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? CompletedAtUtc,
    long TotalDurationMs,
    int TotalChecks,
    int CompletedChecks,
    int PassedCount,
    int WarningCount,
    int FailedCount,
    int SkippedCount,
    int TimedOutCount,
    int ProgressPercent,
    string? CurrentCheckName,
    string OverallSummary,
    IReadOnlyList<DiagnosticCheckResultDto> Checks);
