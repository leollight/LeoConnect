using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using RemoteDesktop.Infrastructure.Persistence;

#nullable disable

namespace RemoteDesktop.Infrastructure.Persistence.Migrations
{
    [DbContext(typeof(ApplicationDbContext))]
    [Migration("20261127223500_Stage2G15ThreeRoleSingleAdminAndConsentCeiling")]
    public partial class Stage2G15ThreeRoleSingleAdminAndConsentCeiling : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // 1. Non-destructively migrate legacy roles (Admin -> Administrator; Operator/Viewer -> Controller).
            migrationBuilder.Sql(
                "UPDATE users SET \"Role\" = 'Administrator' WHERE \"Role\" = 'Admin';");
            migrationBuilder.Sql(
                "UPDATE users SET \"Role\" = 'Controller' WHERE \"Role\" NOT IN ('Administrator', 'Controller');");
            migrationBuilder.Sql(
                "UPDATE controller_activation_keys SET \"TargetRole\" = 'Controller' WHERE \"TargetRole\" <> 'Controller';");

            // 2. Align defaults for three-role model.
            migrationBuilder.AlterColumn<string>(
                name: "Role",
                table: "users",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "Controller",
                oldClrType: typeof(string),
                oldType: "character varying(32)",
                oldMaxLength: 32);

            migrationBuilder.AlterColumn<string>(
                name: "TargetRole",
                table: "controller_activation_keys",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                defaultValue: "Controller",
                oldClrType: typeof(string),
                oldType: "character varying(32)",
                oldMaxLength: 32);

            // 3. Enforce single-Administrator partial unique index and valid role CHECK constraints at the DB layer.
            migrationBuilder.CreateIndex(
                name: "IX_users_SingleAdministrator",
                table: "users",
                column: "Role",
                unique: true,
                filter: "\"Role\" = 'Administrator'");

            migrationBuilder.AddCheckConstraint(
                name: "CK_users_Role_Valid",
                table: "users",
                sql: "\"Role\" IN ('Administrator', 'Controller')");

            migrationBuilder.AddCheckConstraint(
                name: "CK_controller_activation_keys_TargetRole_ControllerOnly",
                table: "controller_activation_keys",
                sql: "\"TargetRole\" = 'Controller'");

            // 4. Persist Host-consented permission ceiling on devices (non-destructively backfilled).
            migrationBuilder.AddColumn<int>(
                name: "ConsentedPermissions",
                table: "devices",
                type: "integer",
                nullable: false,
                defaultValue: 15);

            migrationBuilder.AddColumn<bool>(
                name: "ConsentedUnattendedAccess",
                table: "devices",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.Sql(
                "UPDATE devices SET \"ConsentedUnattendedAccess\" = \"UnattendedAccessEnabled\";");
            migrationBuilder.Sql(
                @"UPDATE devices d
                  SET ""ConsentedPermissions"" = COALESCE(
                      (SELECT dp.""Permissions""
                       FROM device_permissions dp
                       WHERE dp.""DeviceId"" = d.""Id"" AND dp.""UserId"" = d.""OwnerUserId""
                       LIMIT 1),
                      15);");

            // 5. Persist adaptive Direct WebRTC + STUN/TURN policy in deployment_settings.
            migrationBuilder.AddColumn<bool>(
                name: "RelayOnly",
                table: "deployment_settings",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "StunUrls",
                table: "deployment_settings",
                type: "character varying(1024)",
                maxLength: 1024,
                nullable: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_users_SingleAdministrator",
                table: "users");

            migrationBuilder.DropCheckConstraint(
                name: "CK_users_Role_Valid",
                table: "users");

            migrationBuilder.DropCheckConstraint(
                name: "CK_controller_activation_keys_TargetRole_ControllerOnly",
                table: "controller_activation_keys");

            migrationBuilder.DropColumn(
                name: "ConsentedPermissions",
                table: "devices");

            migrationBuilder.DropColumn(
                name: "ConsentedUnattendedAccess",
                table: "devices");

            migrationBuilder.DropColumn(
                name: "RelayOnly",
                table: "deployment_settings");

            migrationBuilder.DropColumn(
                name: "StunUrls",
                table: "deployment_settings");

            migrationBuilder.AlterColumn<string>(
                name: "Role",
                table: "users",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "character varying(32)",
                oldMaxLength: 32,
                oldDefaultValue: "Controller");

            migrationBuilder.AlterColumn<string>(
                name: "TargetRole",
                table: "controller_activation_keys",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "character varying(32)",
                oldMaxLength: 32,
                oldDefaultValue: "Controller");

            // Non-destructively map back if rolled down.
            migrationBuilder.Sql(
                "UPDATE users SET \"Role\" = 'Admin' WHERE \"Role\" = 'Administrator';");
            migrationBuilder.Sql(
                "UPDATE users SET \"Role\" = 'Operator' WHERE \"Role\" = 'Controller';");
            migrationBuilder.Sql(
                "UPDATE controller_activation_keys SET \"TargetRole\" = 'Operator' WHERE \"TargetRole\" = 'Controller';");
        }
    }
}
