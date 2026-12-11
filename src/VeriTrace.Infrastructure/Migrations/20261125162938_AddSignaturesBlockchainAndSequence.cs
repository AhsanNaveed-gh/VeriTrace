using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace VeriTrace.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddSignaturesBlockchainAndSequence : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTime>(
                name: "BlockchainAnchoredAtUtc",
                table: "Evidences",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "BlockchainNetwork",
                table: "Evidences",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "BlockchainTxHash",
                table: "Evidences",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DigitalSignatureBase64",
                table: "Evidences",
                type: "text",
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "MitreTechniqueId",
                table: "Evidences",
                type: "text",
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "MitreTechniqueName",
                table: "Evidences",
                type: "text",
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "SignerPublicKeySpkiBase64",
                table: "Evidences",
                type: "text",
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "DigitalSignatureBase64",
                table: "ChainOfCustodyLogs",
                type: "text",
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<long>(
                name: "SequenceNumber",
                table: "ChainOfCustodyLogs",
                type: "bigint",
                nullable: false,
                defaultValue: 0L);

            migrationBuilder.Sql("""
    WITH numbered AS (
        SELECT "Id", ROW_NUMBER() OVER (ORDER BY "Timestamp" ASC, "Id" ASC) AS rn
        FROM "ChainOfCustodyLogs"
    )
    UPDATE "ChainOfCustodyLogs" c
    SET "SequenceNumber" = numbered.rn
    FROM numbered
    WHERE c."Id" = numbered."Id";
    """);

            migrationBuilder.CreateIndex(
                name: "IX_ChainOfCustodyLogs_SequenceNumber",
                table: "ChainOfCustodyLogs",
                column: "SequenceNumber",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_ChainOfCustodyLogs_SequenceNumber",
                table: "ChainOfCustodyLogs");

            migrationBuilder.DropColumn(
                name: "BlockchainAnchoredAtUtc",
                table: "Evidences");

            migrationBuilder.DropColumn(
                name: "BlockchainNetwork",
                table: "Evidences");

            migrationBuilder.DropColumn(
                name: "BlockchainTxHash",
                table: "Evidences");

            migrationBuilder.DropColumn(
                name: "DigitalSignatureBase64",
                table: "Evidences");

            migrationBuilder.DropColumn(
                name: "MitreTechniqueId",
                table: "Evidences");

            migrationBuilder.DropColumn(
                name: "MitreTechniqueName",
                table: "Evidences");

            migrationBuilder.DropColumn(
                name: "SignerPublicKeySpkiBase64",
                table: "Evidences");

            migrationBuilder.DropColumn(
                name: "DigitalSignatureBase64",
                table: "ChainOfCustodyLogs");

            migrationBuilder.DropColumn(
                name: "SequenceNumber",
                table: "ChainOfCustodyLogs");
        }
    }
}
