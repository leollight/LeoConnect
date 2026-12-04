using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using RemoteDesktop.Infrastructure.Persistence;

#nullable disable

namespace RemoteDesktop.Infrastructure.Persistence.Migrations
{
    [DbContext(typeof(ApplicationDbContext))]
    [Migration("20261127100000_Stage2G1OneLinkInvitationLifecycle")]
    public partial class Stage2G1OneLinkInvitationLifecycle : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "ControllerDeviceId",
                table: "enrolment_tokens",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ControllerDeviceName",
                table: "enrolment_tokens",
                type: "character varying(128)",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "OrganisationName",
                table: "enrolment_tokens",
                type: "character varying(128)",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ConfiguredBackendUrl",
                table: "enrolment_tokens",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LifecycleState",
                table: "enrolment_tokens",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "Created");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "DeliveredAt",
                table: "enrolment_tokens",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "OpenedAt",
                table: "enrolment_tokens",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "DownloadedAt",
                table: "enrolment_tokens",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "DownloadCount",
                table: "enrolment_tokens",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "ConsentPromptedAt",
                table: "enrolment_tokens",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "InstallationStartedAt",
                table: "enrolment_tokens",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "CompletedAt",
                table: "enrolment_tokens",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LifecycleUpdatedAt",
                table: "enrolment_tokens",
                type: "timestamp with time zone",
                nullable: false,
                defaultValue: new DateTimeOffset(new DateTime(2026, 11, 27, 0, 0, 0, DateTimeKind.Unspecified), TimeSpan.Zero));

            migrationBuilder.AddColumn<string>(
                name: "LastLifecycleError",
                table: "enrolment_tokens",
                type: "character varying(512)",
                maxLength: 512,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_enrolment_tokens_LifecycleState",
                table: "enrolment_tokens",
                column: "LifecycleState");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_enrolment_tokens_LifecycleState",
                table: "enrolment_tokens");

            migrationBuilder.DropColumn(name: "ControllerDeviceId", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "ControllerDeviceName", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "OrganisationName", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "ConfiguredBackendUrl", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "LifecycleState", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "DeliveredAt", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "OpenedAt", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "DownloadedAt", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "DownloadCount", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "ConsentPromptedAt", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "InstallationStartedAt", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "CompletedAt", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "LifecycleUpdatedAt", table: "enrolment_tokens");
            migrationBuilder.DropColumn(name: "LastLifecycleError", table: "enrolment_tokens");
        }
    }
}
