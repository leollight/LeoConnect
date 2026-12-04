using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using RemoteDesktop.Infrastructure.Persistence;

#nullable disable

namespace RemoteDesktop.Infrastructure.Persistence.Migrations
{
    [DbContext(typeof(ApplicationDbContext))]
    [Migration("20261127143000_Stage2G14ActivationNetworkAndSigning")]
    public partial class Stage2G14ActivationNetworkAndSigning : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "MaxHostQuota",
                table: "users",
                type: "integer",
                nullable: false,
                defaultValue: 10);

            migrationBuilder.AddColumn<Guid>(
                name: "ActivatedViaKeyId",
                table: "users",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastObservedPublicIp",
                table: "devices",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastReportedPrivateIp",
                table: "devices",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastIntermediaryProxyIp",
                table: "devices",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "FirstObservedNetworkAt",
                table: "devices",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LastObservedNetworkAt",
                table: "devices",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastObservedPublicIp",
                table: "controller_devices",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastReportedPrivateIp",
                table: "controller_devices",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastIntermediaryProxyIp",
                table: "controller_devices",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "FirstObservedNetworkAt",
                table: "controller_devices",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LastObservedNetworkAt",
                table: "controller_devices",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "HostPublicIp",
                table: "sessions",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "HostPrivateIp",
                table: "sessions",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ControllerPublicIp",
                table: "sessions",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ControllerPrivateIp",
                table: "sessions",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ConnectionMode",
                table: "sessions",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "controller_activation_keys",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    KeyHash = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    KeyPreview = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    IssuedByUserId = table.Column<Guid>(type: "uuid", nullable: false),
                    IssuedByEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    TargetRole = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    AssignedEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    MaxHostQuota = table.Column<int>(type: "integer", nullable: false),
                    MaxUses = table.Column<int>(type: "integer", nullable: false),
                    UsedCount = table.Column<int>(type: "integer", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    RevokedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    RevokedByEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    LastUsedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Note = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_controller_activation_keys", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "network_observations",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    EntityKind = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    DeviceId = table.Column<Guid>(type: "uuid", nullable: false),
                    DeviceName = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: true),
                    SessionId = table.Column<Guid>(type: "uuid", nullable: true),
                    ObservedPublicIp = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ReportedPrivateIp = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    TurnRelayAddress = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    IntermediaryProxyAddress = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    ConnectionMode = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    FirstObservedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastObservedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    IsCurrent = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_network_observations", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_controller_activation_keys_ExpiresAt",
                table: "controller_activation_keys",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_controller_activation_keys_KeyHash",
                table: "controller_activation_keys",
                column: "KeyHash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_network_observations_EntityKind_DeviceId_IsCurrent",
                table: "network_observations",
                columns: new[] { "EntityKind", "DeviceId", "IsCurrent" });

            migrationBuilder.CreateIndex(
                name: "IX_network_observations_LastObservedAt",
                table: "network_observations",
                column: "LastObservedAt");

            migrationBuilder.CreateIndex(
                name: "IX_network_observations_SessionId",
                table: "network_observations",
                column: "SessionId");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(name: "controller_activation_keys");
            migrationBuilder.DropTable(name: "network_observations");

            migrationBuilder.DropColumn(name: "MaxHostQuota", table: "users");
            migrationBuilder.DropColumn(name: "ActivatedViaKeyId", table: "users");

            migrationBuilder.DropColumn(name: "LastObservedPublicIp", table: "devices");
            migrationBuilder.DropColumn(name: "LastReportedPrivateIp", table: "devices");
            migrationBuilder.DropColumn(name: "LastIntermediaryProxyIp", table: "devices");
            migrationBuilder.DropColumn(name: "FirstObservedNetworkAt", table: "devices");
            migrationBuilder.DropColumn(name: "LastObservedNetworkAt", table: "devices");

            migrationBuilder.DropColumn(name: "LastObservedPublicIp", table: "controller_devices");
            migrationBuilder.DropColumn(name: "LastReportedPrivateIp", table: "controller_devices");
            migrationBuilder.DropColumn(name: "LastIntermediaryProxyIp", table: "controller_devices");
            migrationBuilder.DropColumn(name: "FirstObservedNetworkAt", table: "controller_devices");
            migrationBuilder.DropColumn(name: "LastObservedNetworkAt", table: "controller_devices");

            migrationBuilder.DropColumn(name: "HostPublicIp", table: "sessions");
            migrationBuilder.DropColumn(name: "HostPrivateIp", table: "sessions");
            migrationBuilder.DropColumn(name: "ControllerPublicIp", table: "sessions");
            migrationBuilder.DropColumn(name: "ControllerPrivateIp", table: "sessions");
            migrationBuilder.DropColumn(name: "ConnectionMode", table: "sessions");
        }
    }
}
