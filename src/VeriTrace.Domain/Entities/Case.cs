using VeriTrace.Domain.Enums;

namespace VeriTrace.Domain.Entities;


public class Case
{
    public Guid Id { get;set; } = Guid.NewGuid();
    public string Title{ get;set; } = string.Empty;
    public Guid InvestigatorId{ get;set; }
    public User? Investigator { get;set; }
    public CaseStatus Status{ get;set; } = CaseStatus.Open;
    public string Observations { get;set; } = string.Empty;
    public DateTime CreatedAt { get;set; } = DateTime.UtcNow;
    public ICollection<HoneypotEvent> Events {get;set;} = new List<HoneypotEvent>();
}