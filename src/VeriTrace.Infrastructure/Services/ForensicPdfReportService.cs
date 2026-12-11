using System.Security.Cryptography;
using System.Text;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;

namespace VeriTrace.Infrastructure.Services;

public sealed record ForensicPdfModel(
    long ChainIndex,
    DateTimeOffset CapturedAtUtc,
    string SourceIp,
    string EndpointPath,
    string AttackType,
    string Severity,
    string MitreTechniqueId,
    string MitreTechniqueName,
    string Payload,
    string PreviousHash,
    string CurrentHash,
    string SignatureBase64,
    string PublicKeySpkiBase64,
    bool IsSignatureValid,
    bool IsChainLinkValid,
    string? BlockchainNetwork,
    string? BlockchainTxHash
);

public sealed class ForensicPdfReportService
{
    private static readonly TimeZoneInfo PakistanTz = ResolvePakistanTimeZone();

    public byte[] GenerateReport(ForensicPdfModel model)
    {
        var utcTime = model.CapturedAtUtc.ToUniversalTime();
        var pktTime = TimeZoneInfo.ConvertTime(utcTime, PakistanTz);
        var pubKeyFingerprint = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(model.PublicKeySpkiBase64 ?? string.Empty))
        ).ToLowerInvariant();

        var doc = Document.Create(container =>
        {
            container.Page(page =>
            {
                page.Size(PageSizes.A4);
                page.Margin(28);
                page.DefaultTextStyle(x => x.FontSize(9.5f));

                page.Header().Column(h =>
                {
                    h.Item().Text("VeriTrace — Digital Forensic Evidence Certificate")
                        .SemiBold().FontSize(16);
                    h.Item().Text($"Chain Sequence #{model.ChainIndex} | Generated {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss 'UTC'}")
                        .FontSize(8.5f).FontColor(Colors.Grey.Darken2);
                });

                page.Content().PaddingTop(10).Column(col =>
                {
                    col.Spacing(7);

                    col.Item().Text("1. Incident & Classification Metadata").SemiBold().FontSize(11);
                    col.Item().Text($"Timestamp (UTC): {utcTime:yyyy-MM-dd HH:mm:ss.fff 'UTC' (zzz)}");
                    col.Item().Text($"Timestamp (PKT): {pktTime:yyyy-MM-dd HH:mm:ss.fff 'PKT' (zzz)}");
                    col.Item().Text($"Source IP: {model.SourceIp}");
                    col.Item().Text($"Target Endpoint: {model.EndpointPath}");
                    col.Item().Text($"Attack Type: {model.AttackType} | Severity: {model.Severity}");
                    col.Item().Text($"MITRE ATT&CK: {model.MitreTechniqueId} — {model.MitreTechniqueName}");

                    col.Item().PaddingTop(6).Text("2. Integrity, Digital Signature & Blockchain Anchor").SemiBold().FontSize(11);
                    col.Item().Text($"Hash Chain Continuity: {(model.IsChainLinkValid ? "VERIFIED" : "BROKEN / TAMPERED")}");
                    col.Item().Text($"ECDSA P-256 Signature: {(model.IsSignatureValid ? "VERIFIED" : "INVALID / TAMPERED")}");
                    col.Item().Text($"Signer Public Key SHA-256: {pubKeyFingerprint}").FontSize(8.5f);
                    col.Item().Text($"Previous Block Hash: {model.PreviousHash}").FontSize(8.5f);
                    col.Item().Text($"Current Block Hash:  {model.CurrentHash}").FontSize(8.5f);
                    col.Item().Text($"Digital Signature (Base64): {model.SignatureBase64}").FontSize(8f);
                    col.Item().Text($"External Blockchain Network: {model.BlockchainNetwork ?? "Pending / Unanchored"}").FontSize(8.5f);
                    col.Item().Text($"External Blockchain TX Hash: {model.BlockchainTxHash ?? "N/A"}").FontSize(8.5f);

                    col.Item().PaddingTop(6).Text("3. Captured Raw Attack Payload").SemiBold().FontSize(11);
                    col.Item().Background(Colors.Grey.Lighten4).Padding(8).Text(
                        string.IsNullOrEmpty(model.Payload) ? "<empty payload>" : model.Payload
                    ).FontSize(8.5f);
                });

                page.Footer().AlignCenter().Text(x =>
                {
                    x.Span("VeriTrace Cryptographic Chain of Custody — Page ");
                    x.CurrentPageNumber();
                    x.Span(" of ");
                    x.TotalPages();
                });
            });
        });

        return doc.GeneratePdf();
    }

    private static TimeZoneInfo ResolvePakistanTimeZone()
    {
        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById("Asia/Karachi");
        }
        catch (TimeZoneNotFoundException)
        {
            return TimeZoneInfo.FindSystemTimeZoneById("Pakistan Standard Time");
        }
    }
}