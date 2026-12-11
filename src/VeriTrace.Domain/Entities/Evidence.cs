namespace VeriTrace.Domain.Entities;

public class Evidence
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid HoneypotEventId { get; set; }
    public HoneypotEvent? HoneypotEvent { get; set; }

    public string RawData { get; set; } = string.Empty;
    public string SHA256Hash { get; set; } = string.Empty;

    // Digital Signature (prevents silent DB modification even by an administrator)
    public string DigitalSignatureBase64 { get; set; } = string.Empty;
    public string SignerPublicKeySpkiBase64 { get; set; } = string.Empty;

    // MITRE ATT&CK Classification Metadata
    public string MitreTechniqueId { get; set; } = string.Empty;
    public string MitreTechniqueName { get; set; } = string.Empty;

    // External Blockchain Anchoring Metadata (replaces blockchain_anchor.txt)
    public string? BlockchainTxHash { get; set; }
    public string? BlockchainNetwork { get; set; }
    public DateTime? BlockchainAnchoredAtUtc { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public ICollection<ChainOfCustodyLog> CustodyLogs { get; set; } = new List<ChainOfCustodyLog>();
}