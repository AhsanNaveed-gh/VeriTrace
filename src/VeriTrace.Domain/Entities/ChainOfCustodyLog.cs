namespace VeriTrace.Domain.Entities;

public class ChainOfCustodyLog
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public long SequenceNumber { get; set; }
    public Guid EvidenceId { get; set; }
    public Evidence? Evidence { get; set; }
    public string Action { get; set; } = string.Empty;
    public string PerformedBy { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string PreviousHash { get; set; } = string.Empty;
    public string CurrentHash { get; set; } = string.Empty;
    public string DigitalSignatureBase64 { get; set; } = string.Empty;
}