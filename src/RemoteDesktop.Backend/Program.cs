using System.Net;
using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Hubs;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOptions<ForwardedHeadersOptions>()
    .Configure<IConfiguration>((options, config) =>
    {
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
        options.ForwardLimit = Math.Clamp(config.GetValue("ReverseProxy:ForwardLimit", 1), 1, 5);
        options.KnownProxies.Clear();
        options.KnownIPNetworks.Clear();

        if (config.GetValue("ReverseProxy:TrustLoopback", false))
        {
            options.KnownProxies.Add(IPAddress.Loopback);
            options.KnownProxies.Add(IPAddress.IPv6Loopback);
        }

        var knownProxies = config.GetSection("ReverseProxy:KnownProxies").Get<string[]>() ?? Array.Empty<string>();
        foreach (var proxyIp in knownProxies)
        {
            if (IPAddress.TryParse(proxyIp, out var ip))
                options.KnownProxies.Add(ip);
        }

        var knownNetworks = config.GetSection("ReverseProxy:KnownNetworks").Get<string[]>() ?? Array.Empty<string>();
        foreach (var cidr in knownNetworks)
        {
            if (System.Net.IPNetwork.TryParse(cidr, out var network))
                options.KnownIPNetworks.Add(network);
        }
    });

builder.Services.AddControllers()
    .AddJsonOptions(opt => opt.JsonSerializerOptions.Converters.Add(new JsonStringEnumConverter()));
builder.Services.AddSignalR(opt => opt.MaximumReceiveMessageSize = 512_000)
    .AddJsonProtocol(opt => opt.PayloadSerializerOptions.Converters.Add(new JsonStringEnumConverter()));

builder.Services.AddSingleton(sp =>
{
    var config = sp.GetRequiredService<IConfiguration>();
    var opts = new SecurityOptions();
    config.GetSection("Security").Bind(opts);
    if (int.TryParse(config["Security:AccessTokenLifetimeMinutes"], out var accessMins) && accessMins > 0)
        opts.AccessTokenLifetime = TimeSpan.FromMinutes(accessMins);
    if (int.TryParse(config["Security:RefreshTokenLifetimeDays"], out var refreshDays) && refreshDays > 0)
        opts.RefreshTokenLifetime = TimeSpan.FromDays(refreshDays);
    if (int.TryParse(config["Security:DeviceTokenLifetimeMinutes"], out var deviceMins) && deviceMins > 0)
        opts.DeviceTokenLifetime = TimeSpan.FromMinutes(deviceMins);
    return opts;
});

builder.Services.AddSingleton(sp =>
{
    var config = sp.GetRequiredService<IConfiguration>();
    var env = sp.GetRequiredService<IHostEnvironment>();
    var key = ServerSecretProvisioner.LoadOrProvisionSigningKey(
        config,
        env.ContentRootPath,
        allowDevelopmentAutoGeneration: env.IsDevelopment());
    return new LoadedSigningKey(key);
});

builder.Services.AddSingleton<ITokenService>(sp =>
{
    var opts = sp.GetRequiredService<SecurityOptions>();
    var signingKey = sp.GetRequiredService<LoadedSigningKey>().Value;
    return new JwtTokenService(opts, signingKey);
});

builder.Services.AddSingleton<ITotpService>(sp =>
{
    var signingKey = sp.GetRequiredService<LoadedSigningKey>().Value;
    return new TotpService(signingKey);
});

builder.Services.AddSingleton<IPasswordHasher, Pbkdf2PasswordHasher>();
builder.Services.AddSingleton<IDeviceIdentityService, DeviceIdentityService>();
builder.Services.AddSingleton<ISessionAuthorisationService, SessionAuthorisationService>();
builder.Services.AddSingleton<SignallingConnectionTracker>();
builder.Services.AddSingleton(sp => EmailOptions.Load(sp.GetRequiredService<IConfiguration>()));
builder.Services.AddSingleton<IEmailSender, ConfiguredEmailSender>();

builder.Services.AddScoped<IDeviceChallengeStore, EfDeviceChallengeStore>();
builder.Services.AddScoped<ISessionParticipantAuthorizer, SessionParticipantAuthorizer>();
builder.Services.AddScoped<IEffectiveRelayService, EffectiveRelayService>();
builder.Services.AddScoped<ControlPlaneNotifier>();
builder.Services.AddScoped<NetworkObservationService>();
builder.Services.AddHttpClient();
builder.Services.AddScoped<HostCreditService>();
builder.Services.AddScoped<ServerMigrationService>();
builder.Services.AddSingleton<ISystemDiagnosticsService, SystemDiagnosticsService>();
builder.Services.AddSingleton<StaleSessionCleanupService>();
builder.Services.AddSingleton<IStaleSessionCleanupService>(sp => sp.GetRequiredService<StaleSessionCleanupService>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<StaleSessionCleanupService>());

builder.Services.AddRateLimiter(_ => { });
builder.Services.AddOptions<RateLimiterOptions>()
    .Configure<IConfiguration>((options, config) =>
    {
        var authPermitLimit = Math.Max(1, config.GetValue("Security:AuthRateLimitPermitCount", 20));
        var deviceAuthPermitLimit = Math.Max(1, config.GetValue("Security:DeviceAuthRateLimitPermitCount", 60));
        var invitationPermitLimit = Math.Max(1, config.GetValue("Security:InvitationRateLimitPermitCount", 30));
        var rateLimitWindowSeconds = Math.Max(5, config.GetValue("Security:AuthRateLimitWindowSeconds", 60));

        options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        options.AddPolicy("AuthEndpoints", httpContext =>
        {
            var remoteKey = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            return RateLimitPartition.GetFixedWindowLimiter(remoteKey, _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = authPermitLimit,
                Window = TimeSpan.FromSeconds(rateLimitWindowSeconds),
                QueueLimit = 0,
                AutoReplenishment = true
            });
        });

        options.AddPolicy("DeviceAuthEndpoints", httpContext =>
        {
            var remoteKey = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            return RateLimitPartition.GetFixedWindowLimiter(remoteKey, _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = deviceAuthPermitLimit,
                Window = TimeSpan.FromSeconds(rateLimitWindowSeconds),
                QueueLimit = 0,
                AutoReplenishment = true
            });
        });

        options.AddPolicy("InvitationEndpoints", httpContext =>
        {
            var remoteKey = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            return RateLimitPartition.GetFixedWindowLimiter(remoteKey, _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = invitationPermitLimit,
                Window = TimeSpan.FromSeconds(rateLimitWindowSeconds),
                QueueLimit = 0,
                AutoReplenishment = true
            });
        });
    });

builder.Services.AddSingleton(sp =>
{
    var config = sp.GetRequiredService<IConfiguration>();
    var relayOptions = new RelayOptions();
    config.GetSection("Relay").Bind(relayOptions);
    relayOptions.Host = Environment.GetEnvironmentVariable("TURN_HOST") ?? relayOptions.Host;
    relayOptions.Realm = Environment.GetEnvironmentVariable("TURN_REALM") ?? relayOptions.Realm;
    relayOptions.Transport = Environment.GetEnvironmentVariable("TURN_TRANSPORT") ?? relayOptions.Transport;
    relayOptions.SharedSecret = Environment.GetEnvironmentVariable("TURN_SHARED_SECRET") ?? relayOptions.SharedSecret;
    if (int.TryParse(Environment.GetEnvironmentVariable("TURN_PORT"), out var envTurnPort))
    {
        relayOptions.Port = envTurnPort;
    }
    if (int.TryParse(Environment.GetEnvironmentVariable("TURN_TLS_PORT"), out var envTlsPort) && envTlsPort is > 0 and < 65536)
    {
        relayOptions.TlsPort = envTlsPort;
    }
    if (bool.TryParse(Environment.GetEnvironmentVariable("TURN_ENABLE_TCP_FALLBACK"), out var envTcpFallback))
    {
        relayOptions.EnableTcpFallback = envTcpFallback;
    }
    if (bool.TryParse(Environment.GetEnvironmentVariable("TURN_ENABLE_TLS_FALLBACK"), out var envTlsFallback))
    {
        relayOptions.EnableTlsFallback = envTlsFallback;
    }
    if (bool.TryParse(Environment.GetEnvironmentVariable("TURN_RELAY_ONLY"), out var envRelayOnly))
    {
        relayOptions.RelayOnly = envRelayOnly;
    }
    var envStunUrls = Environment.GetEnvironmentVariable("STUN_URLS");
    if (!string.IsNullOrWhiteSpace(envStunUrls))
    {
        relayOptions.StunUrls = envStunUrls.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }
    return relayOptions;
});

builder.Services.AddSingleton(sp =>
{
    var config = sp.GetRequiredService<IConfiguration>();
    var env = sp.GetRequiredService<IHostEnvironment>();
    var relayOptions = sp.GetRequiredService<RelayOptions>();
    return StartupConfigurationValidator.Validate(config, env, relayOptions);
});

builder.Services.AddSingleton<ITurnCredentialProvider>(sp =>
{
    var relayOptions = sp.GetRequiredService<RelayOptions>();
    return new TurnCredentialProvider(relayOptions.SharedSecret, relayOptions.BuildTurnUris(), relayOptions.RelayOnly);
});

builder.Services.AddDbContext<ApplicationDbContext>((sp, opt) =>
{
    var config = sp.GetRequiredService<IConfiguration>();
    if (config.GetValue("Testing:UseInMemoryDatabase", false))
        return;

    var connectionString = DatabaseDiagnosticsHelper.ResolveConnectionString(config)
        ?? throw new InvalidOperationException("Database connection string is required.");
    opt.UseNpgsql(connectionString);
});

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer();

builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<ITokenService>((options, tokenService) =>
    {
        options.TokenValidationParameters = tokenService.CreateValidationParameters();
        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                var accessToken = context.Request.Query["access_token"];
                var path = context.HttpContext.Request.Path;
                if (!string.IsNullOrEmpty(accessToken) && path.StartsWithSegments("/hubs/signalling"))
                {
                    context.Token = accessToken;
                }
                return Task.CompletedTask;
            },
            OnTokenValidated = async context =>
            {
                var db = context.HttpContext.RequestServices.GetRequiredService<ApplicationDbContext>();
                var jti = context.Principal?.FindFirst("jti")?.Value;
                if (!string.IsNullOrWhiteSpace(jti))
                {
                    var revoked = await db.RevokedCredentials.AnyAsync(
                        r => r.CredentialJti == jti,
                        context.HttpContext.RequestAborted);
                    if (revoked)
                    {
                        context.Fail("Access token has been revoked.");
                        return;
                    }
                }

                var participantType = context.Principal?.FindFirst("participant_type")?.Value;
                if (string.Equals(participantType, "device", StringComparison.OrdinalIgnoreCase))
                {
                    var deviceIdStr = context.Principal?.FindFirst("device_id")?.Value;
                    if (!Guid.TryParse(deviceIdStr, out var deviceId))
                    {
                        context.Fail("Invalid device claim.");
                        return;
                    }

                    var device = await db.Devices.AsNoTracking()
                        .FirstOrDefaultAsync(d => d.Id == deviceId, context.HttpContext.RequestAborted);
                    if (device is null || device.IsRevoked || !device.IsApproved)
                    {
                        context.Fail("Device is revoked or no longer approved.");
                        return;
                    }

                    var fpClaim = context.Principal?.FindFirst("device_fingerprint")?.Value;
                    if (string.IsNullOrWhiteSpace(fpClaim))
                    {
                        context.Fail("Device key fingerprint claim is missing.");
                        return;
                    }

                    var keyStillActive = await db.DeviceKeys.AsNoTracking()
                        .AnyAsync(k => k.DeviceId == deviceId && k.Fingerprint == fpClaim && k.RevokedAt == null, context.HttpContext.RequestAborted);
                    if (!keyStillActive)
                    {
                        context.Fail("Device key bound to this token has been revoked or rotated.");
                    }
                }
                else if (string.Equals(participantType, "user", StringComparison.OrdinalIgnoreCase))
                {
                    var userIdStr = context.Principal?.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
                        ?? context.Principal?.FindFirst("sub")?.Value;
                    if (!Guid.TryParse(userIdStr, out var userId))
                    {
                        context.Fail("Invalid user claim.");
                        return;
                    }

                    var user = await db.Users.AsNoTracking()
                        .FirstOrDefaultAsync(u => u.Id == userId, context.HttpContext.RequestAborted);
                    if (user is null || user.IsDisabled)
                    {
                        context.Fail("User account is missing or disabled.");
                        return;
                    }

                    var env = context.HttpContext.RequestServices.GetRequiredService<IHostEnvironment>();
                    var securityOpts = context.HttpContext.RequestServices.GetRequiredService<SecurityOptions>();
                    var enforceEmailVerification = !env.IsDevelopment() || securityOpts.RequireEmailVerification;
                    if (enforceEmailVerification && !user.EmailVerified)
                    {
                        context.Fail("Email address must be verified before signing in or accessing RemoteDesktop.");
                        return;
                    }

                    var tokenStamp = context.Principal?.FindFirst("sec_stamp")?.Value;
                    if (!string.IsNullOrWhiteSpace(user.SecurityStamp)
                        && !string.Equals(tokenStamp, user.SecurityStamp, StringComparison.Ordinal))
                    {
                        context.Fail("Session has been revoked after a password reset or security update. Please sign in again.");
                        return;
                    }

                    var tokenRole = context.Principal?.FindFirst(System.Security.Claims.ClaimTypes.Role)?.Value;
                    if (!AppRoles.IsValidUserAccountRole(user.Role)
                        || !string.Equals(tokenRole, user.Role, StringComparison.Ordinal))
                    {
                        context.Fail("User role claim does not match authoritative account role.");
                    }
                }
            }
        };
    });

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", policy =>
        policy.RequireAuthenticatedUser()
            .RequireClaim("participant_type", "user")
            .RequireRole(AppRoles.Administrator));

    options.AddPolicy("UserAuthenticated", policy =>
        policy.RequireAuthenticatedUser()
            .RequireClaim("participant_type", "user")
            .RequireRole(AppRoles.Administrator, AppRoles.Controller));

    options.AddPolicy("DeviceAuthenticated", policy =>
        policy.RequireAuthenticatedUser()
            .RequireClaim("participant_type", "device")
            .RequireRole(AppRoles.Host));
});

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? Array.Empty<string>();
if (allowedOrigins.Length > 0)
{
    builder.Services.AddCors(options =>
    {
        options.AddDefaultPolicy(policy =>
            policy.WithOrigins(allowedOrigins)
                .AllowAnyHeader()
                .AllowAnyMethod()
                .AllowCredentials());
    });
}

var app = builder.Build();

if (AdminRecoveryCli.IsRecoveryCommand(args))
{
    var exitCode = await AdminRecoveryCli.ExecuteAsync(
        app.Services,
        args,
        Console.In,
        Console.Out,
        Console.Error);
    Environment.ExitCode = exitCode;
    return;
}

var startupValidation = app.Services.GetRequiredService<StartupValidationResult>();
foreach (var warning in startupValidation.Warnings)
{
    Console.WriteLine($"[Config Warning] {warning}");
}
if (!startupValidation.IsValid)
{
    foreach (var error in startupValidation.Errors)
    {
        Console.Error.WriteLine($"[Config Error] {error}");
    }
    throw new InvalidOperationException("Required server configuration validation failed. Review errors above.");
}

if (!app.Configuration.GetValue("Testing:UseInMemoryDatabase", false))
{
    using var startupScope = app.Services.CreateScope();
    var startupDb = startupScope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    if (app.Configuration.GetValue("Database:AutoMigrateOnStartup", false))
    {
        await startupDb.Database.MigrateAsync();
    }

    // Prompt 5 Genuine Availability: at backend startup, ZERO Hosts hold live connections yet.
    // Reset any stale Online/InSession/Reconnecting/Unreachable rows from prior process runs to Offline;
    // genuinely powered-on Hosts reconnect automatically within seconds via SignalR and flip to Online.
    try
    {
        var nowStartup = DateTimeOffset.UtcNow;
        var staleOnlineHosts = await startupDb.Devices
            .Where(d => !d.IsRevoked && d.IsApproved
                && (d.Status == DeviceStatus.Online
                    || d.Status == DeviceStatus.InSession
                    || d.Status == DeviceStatus.Reconnecting
                    || d.Status == DeviceStatus.Unreachable))
            .ToListAsync();
        if (staleOnlineHosts.Count > 0)
        {
            foreach (var h in staleOnlineHosts)
            {
                h.Status = DeviceStatus.Offline;
                h.LastDisconnectedAt ??= h.LastSeenAt ?? h.LastOnlineAt ?? nowStartup;
            }
            await startupDb.SaveChangesAsync();
            Console.WriteLine($"[Startup Presence] Reconciled {staleOnlineHosts.Count} previously active Host(s) to Offline pending live reconnection.");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[Startup Presence Warning] Could not reconcile initial Host presence: {DatabaseDiagnosticsHelper.SanitizeExceptionMessage(ex)}");
    }
}

var trustLoopbackProxy = app.Configuration.GetValue("ReverseProxy:TrustLoopback", false);
var configuredProxies = app.Configuration.GetSection("ReverseProxy:KnownProxies").Get<string[]>() ?? Array.Empty<string>();
var configuredNetworks = app.Configuration.GetSection("ReverseProxy:KnownNetworks").Get<string[]>() ?? Array.Empty<string>();
if (trustLoopbackProxy || configuredProxies.Length > 0 || configuredNetworks.Length > 0)
{
    app.UseWhen(ctx => ctx.Connection.RemoteIpAddress is not null, branch => branch.UseForwardedHeaders());
}

if (allowedOrigins.Length > 0)
{
    app.UseCors();
}

if (!app.Environment.IsDevelopment() && builder.Configuration.GetValue("Server:UseHttpsRedirection", false))
{
    app.UseHttpsRedirection();
}

app.Use(async (context, next) =>
{
    try
    {
        await next();
    }
    catch (Exception ex) when (DatabaseDiagnosticsHelper.IsDatabaseConnectivityException(ex))
    {
        var logger = context.RequestServices
            .GetRequiredService<ILoggerFactory>()
            .CreateLogger("RemoteDesktop.Backend.Database");
        logger.LogError(
            "PostgreSQL unavailable while processing {Method} {Path}: {Reason}",
            context.Request.Method,
            context.Request.Path.Value,
            DatabaseDiagnosticsHelper.SanitizeExceptionMessage(ex));

        if (!context.Response.HasStarted)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsJsonAsync(new
            {
                error = "PostgreSQL database is unavailable.",
                code = "database_unavailable"
            });
        }
    }
});

app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();
app.MapHub<SignallingHub>("/hubs/signalling");
app.Run();

public partial class Program;
