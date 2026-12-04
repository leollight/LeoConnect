using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using RemoteDesktop.Infrastructure.Persistence;

#nullable disable

namespace RemoteDesktop.Infrastructure.Persistence.Migrations
{
    [DbContext(typeof(ApplicationDbContext))]
    [Migration("20261125120000_FoundationSecurityAndUnattendedPackages")]
    public partial class FoundationSecurityAndUnattendedPackages : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "OwnerUserId",
                table: "devices",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "OwnerEmail",
                table: "devices",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "MachineHardwareId",
                table: "devices",
                type: "character varying(128)",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "EnrolmentMode",
                table: "devices",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "Manual");

            migrationBuilder.AddColumn<Guid>(
                name: "EnrolledViaTokenId",
                table: "devices",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "OwnerUserId",
                table: "enrolment_tokens",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "OwnerEmail",
                table: "enrolment_tokens",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "TargetDeviceName",
                table: "enrolment_tokens",
                type: "character varying(128)",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "TargetDeviceId",
                table: "enrolment_tokens",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "PackageId",
                table: "enrolment_tokens",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "AutoApproveOnEnrol",
                table: "enrolment_tokens",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "EnableUnattendedOnEnrol",
                table: "enrolment_tokens",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "RevokedAt",
                table: "enrolment_tokens",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RevokedByEmail",
                table: "enrolment_tokens",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "device_challenges",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    DeviceId = table.Column<Guid>(type: "uuid", nullable: false),
                    NonceHash = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ConsumedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_device_challenges", x => x.Id);
                    table.ForeignKey(
                        name: "FK_device_challenges_devices_DeviceId",
                        column: x => x.DeviceId,
                        principalTable: "devices",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "enrolment_packages",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    TokenId = table.Column<Guid>(type: "uuid", nullable: false),
                    TargetDeviceName = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    OwnerUserId = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    AutoApprove = table.Column<bool>(type: "boolean", nullable: false),
                    EnableUnattendedAccess = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    RevokedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table => table.PrimaryKey("PK_enrolment_packages", x => x.Id));

            migrationBuilder.CreateTable(
                name: "refresh_tokens",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    TokenHash = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    RevokedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ReplacedByTokenHash = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    CreatedByIp = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_refresh_tokens", x => x.Id);
                    table.ForeignKey(
                        name: "FK_refresh_tokens_users_UserId",
                        column: x => x.UserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(name: "IX_devices_MachineHardwareId", table: "devices", column: "MachineHardwareId");
            migrationBuilder.CreateIndex(name: "IX_devices_OwnerUserId", table: "devices", column: "OwnerUserId");
            migrationBuilder.CreateIndex(name: "IX_enrolment_tokens_PackageId", table: "enrolment_tokens", column: "PackageId");
            migrationBuilder.CreateIndex(name: "IX_device_challenges_DeviceId_ExpiresAt", table: "device_challenges", columns: new[] { "DeviceId", "ExpiresAt" });
            migrationBuilder.CreateIndex(name: "IX_device_challenges_NonceHash", table: "device_challenges", column: "NonceHash", unique: true);
            migrationBuilder.CreateIndex(name: "IX_enrolment_packages_OwnerUserId", table: "enrolment_packages", column: "OwnerUserId");
            migrationBuilder.CreateIndex(name: "IX_enrolment_packages_TokenId", table: "enrolment_packages", column: "TokenId", unique: true);
            migrationBuilder.CreateIndex(name: "IX_refresh_tokens_TokenHash", table: "refresh_tokens", column: "TokenHash", unique: true);
            migrationBuilder.CreateIndex(name: "IX_refresh_tokens_UserId", table: "refresh_tokens", column: "UserId");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(name: "device_challenges");
            migrationBuilder.DropTable(name: "enrolment_packages");
            migrationBuilder.DropTable(name: "refresh_tokens");

            migrationBuilder.DropIndex(name: "IX_devices_MachineHardwareId", table: "devices");
            migrationBuilder.DropIndex(name: "IX_devices_OwnerUserId", table: "devices");
            migrationBuilder.DropIndex(name: "IX_enrolment_tokens_PackageId", table: "enrolment_tokens");

            migrationBuilder.DropColumn(name: "OwnerUserId", table: "devices");
            migrationBuilder.DropColumn(name: "OwnerEmail", table: "devices");
            migrationBuilder.DropColumn(name: "MachineHardwareId", table: "devices");
            migrationBuilder.DropColumn(name: "EnrolmentMode", table: "devices");
            migrationBuilder.DropColumn(name: "EnrolledViaTokenId", table: "devices");

            migrationBuilder.DropColumn(name: "OwnerUserId", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "OwnerEmail", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "TargetDeviceName", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "TargetDeviceId", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "PackageId", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "AutoApproveOnEnrol", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "EnableUnattendedOnEnrol", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "RevokedAt", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "RevokedByEmail", table: "enrolment_tokens");
        }
    }
}
