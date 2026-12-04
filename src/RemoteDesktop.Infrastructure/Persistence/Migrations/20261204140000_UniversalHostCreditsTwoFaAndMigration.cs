using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using RemoteDesktop.Infrastructure.Persistence;

#nullable disable

namespace RemoteDesktop.Infrastructure.Persistence.Migrations
{
    [DbContext(typeof(ApplicationDbContext))]
    [Migration("20261204140000_UniversalHostCreditsTwoFaAndMigration")]
    public partial class UniversalHostCreditsTwoFaAndMigration : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // 1. User accounts: username, activation date, authoritative credit balance, optional email 2FA
            migrationBuilder.AddColumn<string>(
                name: "Username",
                table: "users",
                type: "character varying(64)",
                maxLength: 64,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "ActivatedAt",
                table: "users",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "HostCreditBalance",
                table: "users",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<bool>(
                name: "EmailTwoFactorEnabled",
                table: "users",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.Sql("""
                UPDATE users
                SET "Username" = LOWER(SPLIT_PART("Email", '@', 1))
                WHERE "Username" = '' OR "Username" IS NULL;
                UPDATE users
                SET "ActivatedAt" = "CreatedAt"
                WHERE "ActivatedAt" IS NULL;
                """);

            migrationBuilder.CreateIndex(
                name: "IX_users_Username",
                table: "users",
                column: "Username");

            // 2. Activation keys: initial Host credit allocation
            migrationBuilder.AddColumn<int>(
                name: "InitialHostCredits",
                table: "controller_activation_keys",
                type: "integer",
                nullable: false,
                defaultValue: 10);

            // 3. Devices: genuine availability timestamps
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LastConnectedAt",
                table: "devices",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LastDisconnectedAt",
                table: "devices",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LastSeenAt",
                table: "devices",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "ReconnectedAt",
                table: "devices",
                type: "timestamp with time zone",
                nullable: true);

            // 4. Universal invitation management: limit mode, reusable flag, notes
            migrationBuilder.AddColumn<string>(
                name: "LimitMode",
                table: "enrolment_tokens",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "TotalConnections");

            migrationBuilder.AddColumn<bool>(
                name: "IsReusable",
                table: "enrolment_tokens",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "Notes",
                table: "enrolment_tokens",
                type: "character varying(512)",
                maxLength: 512,
                nullable: true);

            // 5. Centralised server & network migration metadata
            migrationBuilder.AddColumn<string>(
                name: "ReplacementBackendBaseUrl",
                table: "deployment_settings",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PreviousBackendBaseUrl",
                table: "deployment_settings",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "MigrationStatus",
                table: "deployment_settings",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "None");

            migrationBuilder.AddColumn<long>(
                name: "ConfigVersion",
                table: "deployment_settings",
                type: "bigint",
                nullable: false,
                defaultValue: 1L);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "MigrationStartedAt",
                table: "deployment_settings",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "MigrationCompletedAt",
                table: "deployment_settings",
                type: "timestamp with time zone",
                nullable: true);

            // 6. Immutable Host-credit ledger table
            migrationBuilder.CreateTable(
                name: "host_credit_transactions",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    Delta = table.Column<int>(type: "integer", nullable: false),
                    BalanceAfter = table.Column<int>(type: "integer", nullable: false),
                    TransactionType = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    IdempotencyKey = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Reason = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    ActorUserId = table.Column<Guid>(type: "uuid", nullable: true),
                    ActorEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    SessionId = table.Column<Guid>(type: "uuid", nullable: true),
                    HostDeviceId = table.Column<Guid>(type: "uuid", nullable: true),
                    CreditCodeId = table.Column<Guid>(type: "uuid", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_credit_transactions", x => x.Id);
                    table.ForeignKey(
                        name: "FK_host_credit_transactions_users_UserId",
                        column: x => x.UserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_host_credit_transactions_IdempotencyKey",
                table: "host_credit_transactions",
                column: "IdempotencyKey",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_host_credit_transactions_UserId_CreatedAt",
                table: "host_credit_transactions",
                columns: new[] { "UserId", "CreatedAt" });

            // 7. Administrator credit redemption codes
            migrationBuilder.CreateTable(
                name: "credit_redemption_codes",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    CodeHash = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    CodePreview = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Credits = table.Column<int>(type: "integer", nullable: false),
                    IssuedByUserId = table.Column<Guid>(type: "uuid", nullable: false),
                    IssuedByEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    Note = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    RevokedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    RevokedByEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    RedeemedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    RedeemedByUserId = table.Column<Guid>(type: "uuid", nullable: true),
                    RedeemedByEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_credit_redemption_codes", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_credit_redemption_codes_CodeHash",
                table: "credit_redemption_codes",
                column: "CodeHash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_credit_redemption_codes_ExpiresAt",
                table: "credit_redemption_codes",
                column: "ExpiresAt");

            // 8. Optional Email 2FA challenges
            migrationBuilder.CreateTable(
                name: "email_two_factor_challenges",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    CodeHash = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    AttemptCount = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    MaxAttempts = table.Column<int>(type: "integer", nullable: false, defaultValue: 5),
                    ResendCount = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    LastSentAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ConsumedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    InvalidatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    RequestedFromIp = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_email_two_factor_challenges", x => x.Id);
                    table.ForeignKey(
                        name: "FK_email_two_factor_challenges_users_UserId",
                        column: x => x.UserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_email_two_factor_challenges_ExpiresAt",
                table: "email_two_factor_challenges",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_email_two_factor_challenges_UserId",
                table: "email_two_factor_challenges",
                column: "UserId");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(name: "email_two_factor_challenges");
            migrationBuilder.DropTable(name: "credit_redemption_codes");
            migrationBuilder.DropTable(name: "host_credit_transactions");

            migrationBuilder.DropIndex(name: "IX_users_Username", table: "users");
            migrationBuilder.DropColumn(name: "Username", table: "users");
            migrationBuilder.DropColumn(name: "ActivatedAt", table: "users");
            migrationBuilder.DropColumn(name: "HostCreditBalance", table: "users");
            migrationBuilder.DropColumn(name: "EmailTwoFactorEnabled", table: "users");

            migrationBuilder.DropColumn(name: "InitialHostCredits", table: "controller_activation_keys");

            migrationBuilder.DropColumn(name: "LastConnectedAt", table: "devices");
            migrationBuilder.DropColumn(name: "LastDisconnectedAt", table: "devices");
            migrationBuilder.DropColumn(name: "LastSeenAt", table: "devices");
            migrationBuilder.DropColumn(name: "ReconnectedAt", table: "devices");

            migrationBuilder.DropColumn(name: "LimitMode", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "IsReusable", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "Notes", table: "enrolment_tokens");

            migrationBuilder.DropColumn(name: "ReplacementBackendBaseUrl", table: "deployment_settings");
            migrationBuilder.DropColumn(name: "PreviousBackendBaseUrl", table: "deployment_settings");
            migrationBuilder.DropColumn(name: "MigrationStatus", table: "deployment_settings");
            migrationBuilder.DropColumn(name: "ConfigVersion", table: "deployment_settings");
            migrationBuilder.DropColumn(name: "MigrationStartedAt", table: "deployment_settings");
            migrationBuilder.DropColumn(name: "MigrationCompletedAt", table: "deployment_settings");
        }
    }
}
