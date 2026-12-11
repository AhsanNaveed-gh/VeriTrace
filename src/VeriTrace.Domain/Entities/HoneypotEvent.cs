using VeriTrace.Domain.Enums;
namespace VeriTrace.Domain.Entities;

public class HoneypotEvent
{
    public Guid Id{ get;set; } = Guid.NewGuid();
    public string SourceIp { get;set; } = string.Empty;
    public string HttpMethod { get;set; } = string.Empty;
    public string RequestPath { get;set; } = string.Empty;
    public string RequestHeaders { get;set; } = string.Empty;
    public string RequestBody { get;set; } = string.Empty;
    public AttackType AttackType  { get;set; } = AttackType.Unknown;
    public Severity Severity { get;set; } = Severity.Medium;
    public DateTime Timestamp { get;set; } = DateTime.UtcNow;
    public Guid? CaseId { get;set; }
    public Case?Case { get;set; }

}