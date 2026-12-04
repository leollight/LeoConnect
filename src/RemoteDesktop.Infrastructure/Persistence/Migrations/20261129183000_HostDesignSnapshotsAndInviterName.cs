using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using RemoteDesktop.Infrastructure.Persistence;

#nullable disable

namespace RemoteDesktop.Infrastructure.Persistence.Migrations
{
    [DbContext(typeof(ApplicationDbContext))]
    [Migration("20261129183000_HostDesignSnapshotsAndInviterName")]
    public partial class HostDesignSnapshotsAndInviterName : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "IssuedByDisplayName",
                table: "enrolment_tokens",
                type: "character varying(128)",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "VersionHistoryJson",
                table: "host_identity_profiles",
                type: "text",
                nullable: true);

            migrationBuilder.DropForeignKey(
                name: "FK_host_profile_builds_host_identity_profiles_ProfileId",
                table: "host_profile_builds");

            migrationBuilder.AlterColumn<Guid>(
                name: "ProfileId",
                table: "host_profile_builds",
                type: "uuid",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "uuid");

            migrationBuilder.AddForeignKey(
                name: "FK_host_profile_builds_host_identity_profiles_ProfileId",
                table: "host_profile_builds",
                column: "ProfileId",
                principalTable: "host_identity_profiles",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_host_profile_builds_host_identity_profiles_ProfileId",
                table: "host_profile_builds");

            migrationBuilder.Sql("DELETE FROM \"host_profile_builds\" WHERE \"ProfileId\" IS NULL;");

            migrationBuilder.AlterColumn<Guid>(
                name: "ProfileId",
                table: "host_profile_builds",
                type: "uuid",
                nullable: false,
                defaultValue: Guid.Empty,
                oldClrType: typeof(Guid),
                oldType: "uuid",
                oldNullable: true);

            migrationBuilder.AddForeignKey(
                name: "FK_host_profile_builds_host_identity_profiles_ProfileId",
                table: "host_profile_builds",
                column: "ProfileId",
                principalTable: "host_identity_profiles",
                principalColumn: "Id",
                onDelete: ReferentialAction.Cascade);

            migrationBuilder.DropColumn(
                name: "VersionHistoryJson",
                table: "host_identity_profiles");

            migrationBuilder.DropColumn(
                name: "IssuedByDisplayName",
                table: "enrolment_tokens");
        }
    }
}
