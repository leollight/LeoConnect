using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Services;

/// <summary>
/// Server-local, operator-authorized Administrator recovery procedure invoked exclusively via CLI
/// (for example over SSH on the host server). Never exposed as a public HTTP endpoint.
/// </summary>
public static class AdminRecoveryCli
{
    public const string PrimaryAdminBootstrapKey = "PRIMARY_ADMIN";

    public static bool IsRecoveryCommand(string[] args) =>
        args.Length > 0 && string.Equals(args[0], "--admin-recovery", StringComparison.OrdinalIgnoreCase);

    public static async Task<int> ExecuteAsync(
        IServiceProvider services,
        string[] args,
        TextReader stdin,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct = default)
    {
        if (args.Length < 2)
        {
            WriteUsage(stderr);
            return 2;
        }

        var subcommand = args[1].Trim().ToLowerInvariant();
        var options = ParseOptions(args.Skip(2).ToArray());

        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();

        return subcommand switch
        {
            "status" => await RunStatusAsync(db, stdout, ct),
            "reset-password" => await RunResetPasswordAsync(db, passwordHasher, options, stdin, stdout, stderr, ct),
            "verify-email" => await RunVerifyEmailAsync(db, options, stdout, stderr, ct),
            "reopen-first-run-setup" => await RunReopenFirstRunSetupAsync(db, options, stdout, stderr, ct),
            _ => FailUsage(stderr, $"Unknown --admin-recovery subcommand '{subcommand}'.")
        };
    }

    private static async Task<int> RunStatusAsync(ApplicationDbContext db, TextWriter stdout, CancellationToken ct)
    {
        var admin = await db.Users.AsNoTracking()
            .FirstOrDefaultAsync(u => u.Role == AppRoles.Administrator, ct);
        var bootstrap = await db.SystemBootstraps.AsNoTracking()
            .FirstOrDefaultAsync(b => b.Key == PrimaryAdminBootstrapKey, ct);
        var totalUsers = await db.Users.CountAsync(ct);
        var totalDevices = await db.Devices.CountAsync(ct);

        await stdout.WriteLineAsync("=== RemoteDesktop Administrator Recovery Status ===");
        await stdout.WriteLineAsync($"Bootstrap Claimed  : {bootstrap is not null}");
        if (bootstrap is not null)
        {
            await stdout.WriteLineAsync($"Bootstrap Email    : {bootstrap.ClaimedByEmail}");
            await stdout.WriteLineAsync($"Bootstrap ClaimedAt: {bootstrap.ClaimedAt:u}");
        }

        if (admin is null)
        {
            await stdout.WriteLineAsync("Administrator Row  : <none — first-run setup open if bootstrap unclaimed>");
        }
        else
        {
            await stdout.WriteLineAsync($"Administrator Id   : {admin.Id}");
            await stdout.WriteLineAsync($"Administrator Email: {admin.Email}");
            await stdout.WriteLineAsync($"Display Name       : {admin.DisplayName}");
            await stdout.WriteLineAsync($"Email Verified     : {admin.EmailVerified} (At: {admin.EmailVerifiedAt?.ToString("u") ?? "never"})");
            await stdout.WriteLineAsync($"Disabled           : {admin.IsDisabled}");
            await stdout.WriteLineAsync($"MFA Enabled        : {admin.MfaEnabled}");
            await stdout.WriteLineAsync($"Lockout End        : {admin.LockoutEnd?.ToString("u") ?? "none"}");
        }

        await stdout.WriteLineAsync($"Total Users        : {totalUsers}");
        await stdout.WriteLineAsync($"Total Devices      : {totalDevices}");
        return 0;
    }

    private static async Task<int> RunResetPasswordAsync(
        ApplicationDbContext db,
        IPasswordHasher passwordHasher,
        Dictionary<string, string?> options,
        TextReader stdin,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct)
    {
        if (!options.ContainsKey("confirm"))
        {
            await stderr.WriteLineAsync("ERROR: Explicit --confirm flag is required to reset the Administrator password.");
            return 2;
        }

        if (!options.TryGetValue("email", out var rawEmail) || string.IsNullOrWhiteSpace(rawEmail))
        {
            await stderr.WriteLineAsync("ERROR: --email <admin-email> is required.");
            return 2;
        }

        var normalizedEmail = rawEmail.Trim().ToLowerInvariant();
        string? newPassword = null;

        if (options.TryGetValue("password-file", out var passwordFile) && !string.IsNullOrWhiteSpace(passwordFile))
        {
            if (!File.Exists(passwordFile))
            {
                await stderr.WriteLineAsync($"ERROR: Password file '{passwordFile}' was not found.");
                return 2;
            }
            newPassword = (await File.ReadAllTextAsync(passwordFile, ct)).TrimEnd('\r', '\n');
        }
        else if (options.ContainsKey("password-stdin"))
        {
            newPassword = (await stdin.ReadToEndAsync(ct)).TrimEnd('\r', '\n');
        }
        else
        {
            await stderr.WriteLineAsync("ERROR: Provide the new password securely via --password-stdin or --password-file <path> (never as a shell command argument).");
            return 2;
        }

        if (!PasswordPolicyValidator.TryValidate(newPassword, out var policyError))
        {
            await stderr.WriteLineAsync($"ERROR: {policyError}");
            return 2;
        }

        var admin = await db.Users.FirstOrDefaultAsync(
            u => u.Email == normalizedEmail && u.Role == AppRoles.Administrator,
            ct);
        if (admin is null)
        {
            await stderr.WriteLineAsync($"ERROR: No Administrator account found with email '{normalizedEmail}'. Run '--admin-recovery status' to inspect the registered Administrator email.");
            return 1;
        }

        var now = DateTimeOffset.UtcNow;
        var markVerified = options.ContainsKey("verify-email");

        await ExecuteInOptionalTransactionAsync(db, async () =>
        {
            admin.PasswordHash = passwordHasher.HashPassword(newPassword);
            admin.IsDisabled = false;
            admin.LockoutEnd = null;
            admin.FailedLoginCount = 0;
            admin.MfaEnabled = false;
            admin.SecurityStamp = Guid.NewGuid().ToString("N");
            if (markVerified && !admin.EmailVerified)
            {
                admin.EmailVerified = true;
                admin.EmailVerifiedAt = now;
            }

            // Revoke all active refresh tokens and outstanding password-reset tokens immediately.
            var activeRefreshTokens = await db.RefreshTokens
                .Where(t => t.UserId == admin.Id && t.RevokedAt == null)
                .ToListAsync(ct);
            foreach (var rt in activeRefreshTokens)
                rt.RevokedAt = now;

            var openResetTokens = await db.PasswordResetTokens
                .Where(t => t.UserId == admin.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
                .ToListAsync(ct);
            foreach (var pr in openResetTokens)
                pr.InvalidatedAt = now;

            db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "AdminRecoveryPasswordReset",
                ActorUserId = admin.Id,
                ActorEmail = "server-operator-cli",
                Summary = $"Server operator reset Administrator password for '{admin.Email}', rotated session security stamp, revoked {activeRefreshTokens.Count} refresh token(s), EmailVerified={admin.EmailVerified}.",
                OccurredAt = now
            });

            await db.SaveChangesAsync(ct);
        }, ct);

        await stdout.WriteLineAsync($"SUCCESS: Administrator password reset for '{admin.Email}'. All previous sessions and refresh tokens have been revoked. EmailVerified={admin.EmailVerified}.");
        return 0;
    }

    private static async Task<int> RunVerifyEmailAsync(
        ApplicationDbContext db,
        Dictionary<string, string?> options,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct)
    {
        if (!options.ContainsKey("confirm"))
        {
            await stderr.WriteLineAsync("ERROR: Explicit --confirm flag is required to verify an account via operator CLI.");
            return 2;
        }

        if (!options.TryGetValue("email", out var rawEmail) || string.IsNullOrWhiteSpace(rawEmail))
        {
            await stderr.WriteLineAsync("ERROR: --email <account-email> is required.");
            return 2;
        }

        var normalizedEmail = rawEmail.Trim().ToLowerInvariant();
        var user = await db.Users.FirstOrDefaultAsync(u => u.Email == normalizedEmail, ct);
        if (user is null)
        {
            await stderr.WriteLineAsync($"ERROR: No account found with email '{normalizedEmail}'.");
            return 1;
        }

        var now = DateTimeOffset.UtcNow;
        user.EmailVerified = true;
        user.EmailVerifiedAt ??= now;

        var pendingTokens = await db.EmailVerificationTokens
            .Where(t => t.UserId == user.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
            .ToListAsync(ct);
        foreach (var token in pendingTokens)
            token.InvalidatedAt = now;

        db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "AdminRecoveryEmailVerified",
            ActorUserId = user.Id,
            ActorEmail = "server-operator-cli",
            Summary = $"Server operator explicitly verified email for account '{user.Email}' (Role={user.Role}).",
            OccurredAt = now
        });

        await db.SaveChangesAsync(ct);
        await stdout.WriteLineAsync($"SUCCESS: Account '{user.Email}' (Role={user.Role}) is now marked email-verified.");
        return 0;
    }

    private static async Task<int> RunReopenFirstRunSetupAsync(
        ApplicationDbContext db,
        Dictionary<string, string?> options,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct)
    {
        if (!options.ContainsKey("confirm-reopen-admin-setup"))
        {
            await stderr.WriteLineAsync("ERROR: Explicit --confirm-reopen-admin-setup flag is required.");
            return 2;
        }

        if (!options.TryGetValue("archive-admin-email", out var expectedEmail) || string.IsNullOrWhiteSpace(expectedEmail))
        {
            await stderr.WriteLineAsync("ERROR: --archive-admin-email <current-admin-email> is required to confirm which Administrator account is being archived.");
            return 2;
        }

        var normalizedExpected = expectedEmail.Trim().ToLowerInvariant();
        var admin = await db.Users.FirstOrDefaultAsync(u => u.Role == AppRoles.Administrator, ct);
        if (admin is null)
        {
            await stderr.WriteLineAsync("ERROR: No active Administrator account exists.");
            return 1;
        }

        if (!string.Equals(admin.Email, normalizedExpected, StringComparison.OrdinalIgnoreCase))
        {
            await stderr.WriteLineAsync($"ERROR: Confirmation email mismatch. Registered Administrator is '{admin.Email}', not '{normalizedExpected}'.");
            return 1;
        }

        var now = DateTimeOffset.UtcNow;

        await ExecuteInOptionalTransactionAsync(db, async () =>
        {
            // Archive/disable ONLY the forgotten Administrator row without deleting foreign-keyed history,
            // unrelated users, devices, sessions, or deployment settings.
            var archivedEmail = $"archived-admin-{now:yyyyMMddHHmmss}-{admin.Id.ToString("N")[..8]}@archived.local";
            var originalEmail = admin.Email;
            admin.Role = AppRoles.Controller;
            admin.IsDisabled = true;
            admin.Email = archivedEmail;
            admin.SecurityStamp = Guid.NewGuid().ToString("N");

            var activeRefreshTokens = await db.RefreshTokens
                .Where(t => t.UserId == admin.Id && t.RevokedAt == null)
                .ToListAsync(ct);
            foreach (var rt in activeRefreshTokens)
                rt.RevokedAt = now;

            var bootstrap = await db.SystemBootstraps
                .FirstOrDefaultAsync(b => b.Key == PrimaryAdminBootstrapKey, ct);
            if (bootstrap is not null)
                db.SystemBootstraps.Remove(bootstrap);

            db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "AdminRecoveryFirstRunReopened",
                ActorUserId = admin.Id,
                ActorEmail = "server-operator-cli",
                Summary = $"Server operator archived forgotten Administrator '{originalEmail}' (disabled as '{archivedEmail}'), revoked {activeRefreshTokens.Count} refresh token(s), and reopened atomic first-run Administrator setup while preserving all unrelated data.",
                OccurredAt = now
            });

            await db.SaveChangesAsync(ct);
        }, ct);

        await stdout.WriteLineAsync($"SUCCESS: Archived forgotten Administrator '{normalizedExpected}' (preserved all unrelated users, devices, sessions, and settings) and reopened atomic first-run Administrator setup.");
        return 0;
    }

    private static async Task ExecuteInOptionalTransactionAsync(
        ApplicationDbContext db,
        Func<Task> action,
        CancellationToken ct)
    {
        if (db.Database.IsRelational())
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            await action();
            await tx.CommitAsync(ct);
        }
        else
        {
            await action();
        }
    }

    private static Dictionary<string, string?> ParseOptions(string[] tokens)
    {
        var map = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < tokens.Length; i++)
        {
            var token = tokens[i];
            if (!token.StartsWith("--", StringComparison.Ordinal))
                continue;

            var key = token[2..];
            if (i + 1 < tokens.Length && !tokens[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                map[key] = tokens[i + 1];
                i++;
            }
            else
            {
                map[key] = null;
            }
        }
        return map;
    }

    private static int FailUsage(TextWriter stderr, string error)
    {
        stderr.WriteLine($"ERROR: {error}");
        WriteUsage(stderr);
        return 2;
    }

    private static void WriteUsage(TextWriter writer)
    {
        writer.WriteLine("RemoteDesktop Operator-Authorized Administrator Recovery CLI (local server operator only):");
        writer.WriteLine("  dotnet RemoteDesktop.Backend.dll --admin-recovery status");
        writer.WriteLine("  dotnet RemoteDesktop.Backend.dll --admin-recovery reset-password --email <admin-email> (--password-stdin | --password-file <path>) [--verify-email] --confirm");
        writer.WriteLine("  dotnet RemoteDesktop.Backend.dll --admin-recovery verify-email --email <account-email> --confirm");
        writer.WriteLine("  dotnet RemoteDesktop.Backend.dll --admin-recovery reopen-first-run-setup --archive-admin-email <current-admin-email> --confirm-reopen-admin-setup");
    }
}
