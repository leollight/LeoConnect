using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using RemoteDesktop.Infrastructure.Persistence;

#nullable disable

namespace RemoteDesktop.Infrastructure.Persistence.Migrations
{
    [DbContext(typeof(ApplicationDbContext))]
    [Migration("20261129100000_LeoConnectHostIdentityDesigner")]
    public partial class LeoConnectHostIdentityDesigner : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // 1. Add host profile binding and configurable usage count columns to enrolment_tokens.
            migrationBuilder.AddColumn<Guid>(
                name: "HostProfileId",
                table: "enrolment_tokens",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "HostBuildId",
                table: "enrolment_tokens",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "HostProfileVersion",
                table: "enrolment_tokens",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "HostProfileName",
                table: "enrolment_tokens",
                type: "character varying(128)",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "BrandingSnapshotJson",
                table: "enrolment_tokens",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "MaxUses",
                table: "enrolment_tokens",
                type: "integer",
                nullable: false,
                defaultValue: 1);

            migrationBuilder.AddColumn<int>(
                name: "UsedCount",
                table: "enrolment_tokens",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.CreateIndex(
                name: "IX_enrolment_tokens_HostProfileId",
                table: "enrolment_tokens",
                column: "HostProfileId");

            migrationBuilder.CreateIndex(
                name: "IX_enrolment_tokens_HostBuildId",
                table: "enrolment_tokens",
                column: "HostBuildId");

            // 2. Host Identity Designer profiles owned by Controllers/Admins.
            migrationBuilder.CreateTable(
                name: "host_identity_profiles",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerUserId = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    ProfileName = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Version = table.Column<int>(type: "integer", nullable: false, defaultValue: 1),
                    IsArchived = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    BrandingJson = table.Column<string>(type: "text", nullable: false),
                    CustomIconFileName = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    CustomIconSha256 = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    CustomIconStoragePath = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_identity_profiles", x => x.Id);
                    table.ForeignKey(
                        name: "FK_host_identity_profiles_users_OwnerUserId",
                        column: x => x.OwnerUserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_host_identity_profiles_OwnerUserId",
                table: "host_identity_profiles",
                column: "OwnerUserId");

            migrationBuilder.CreateIndex(
                name: "IX_host_identity_profiles_OwnerUserId_IsArchived",
                table: "host_identity_profiles",
                columns: new[] { "OwnerUserId", "IsArchived" });

            // 3. Versioned Host installer build records and artifact metadata.
            migrationBuilder.CreateTable(
                name: "host_profile_builds",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ProfileId = table.Column<Guid>(type: "uuid", nullable: false),
                    ProfileVersion = table.Column<int>(type: "integer", nullable: false),
                    Status = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false, defaultValue: "Pending"),
                    Mode = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false, defaultValue: "Unavailable"),
                    ExecutableFileName = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    BrandingSnapshotJson = table.Column<string>(type: "text", nullable: false),
                    ArtifactFileName = table.Column<string>(type: "character varying(160)", maxLength: 160, nullable: true),
                    ArtifactStoragePath = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    StagedPackageDirectory = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    ArtifactSizeBytes = table.Column<long>(type: "bigint", nullable: true),
                    ArtifactSha256 = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    CapabilitiesJson = table.Column<string>(type: "text", nullable: true),
                    BuildLog = table.Column<string>(type: "text", nullable: true),
                    ErrorMessage = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    CompletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_host_profile_builds", x => x.Id);
                    table.ForeignKey(
                        name: "FK_host_profile_builds_host_identity_profiles_ProfileId",
                        column: x => x.ProfileId,
                        principalTable: "host_identity_profiles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_host_profile_builds_ProfileId",
                table: "host_profile_builds",
                column: "ProfileId");

            migrationBuilder.CreateIndex(
                name: "IX_host_profile_builds_ProfileId_CreatedAt",
                table: "host_profile_builds",
                columns: new[] { "ProfileId", "CreatedAt" });
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "host_profile_builds");

            migrationBuilder.DropTable(
                name: "host_identity_profiles");

            migrationBuilder.DropIndex(
                name: "IX_enrolment_tokens_HostProfileId",
                table: "enrolment_tokens");

            migrationBuilder.DropIndex(
                name: "IX_enrolment_tokens_HostBuildId",
                table: "enrolment_tokens");

            migrationBuilder.DropColumn(
                name: "HostProfileId",
                table: "enrolment_tokens");

            migrationBuilder.DropColumn(
                name: "HostBuildId",
                table: "enrolment_tokens");

            migrationBuilder.DropColumn(
                name: "HostProfileVersion",
                table: "enrolment_tokens");

            migrationBuilder.DropColumn(
                name: "HostProfileName",
                table: "enrolment_tokens");

            migrationBuilder.DropColumn(
                name: "BrandingSnapshotJson",
                table: "enrolment_tokens");

            migrationBuilder.DropColumn(
                name: "MaxUses",
                table: "enrolment_tokens");

            migrationBuilder.DropColumn(
                name: "UsedCount",
                table: "enrolment_tokens");
        }
    }
}
