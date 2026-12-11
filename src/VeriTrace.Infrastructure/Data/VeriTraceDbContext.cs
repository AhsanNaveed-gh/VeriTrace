using Microsoft.EntityFrameworkCore;
using VeriTrace.Domain.Entities;

namespace VeriTrace.Infrastructure.Data
{
    public class VeriTraceAppDbContext : DbContext
    {
        public VeriTraceAppDbContext(DbContextOptions<VeriTraceAppDbContext> options)
            : base(options)
        {
        }

        public DbSet<User> Users => Set<User>();
        public DbSet<Case> Cases => Set<Case>();
        public DbSet<HoneypotEvent> HoneypotEvents => Set<HoneypotEvent>();
        public DbSet<Evidence> Evidences => Set<Evidence>();
        public DbSet<ChainOfCustodyLog> ChainOfCustodyLogs => Set<ChainOfCustodyLog>();
    protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    base.OnModelCreating(modelBuilder);

    // User configuration
    modelBuilder.Entity<User>()
        .HasIndex(u => u.Username)
        .IsUnique();

    modelBuilder.Entity<User>()
        .Property(u => u.Role)
        .HasConversion<string>();

    // Case configuration
    modelBuilder.Entity<Case>()
        .Property(c => c.Status)
        .HasConversion<string>();

    modelBuilder.Entity<Case>()
        .HasOne(c => c.Investigator)
        .WithMany()
        .HasForeignKey(c => c.InvestigatorId)
        .OnDelete(DeleteBehavior.Restrict);

    // HoneypotEvent configuration
    modelBuilder.Entity<HoneypotEvent>()
        .Property(h => h.AttackType)
        .HasConversion<string>();

    modelBuilder.Entity<HoneypotEvent>()
        .Property(h => h.Severity)
        .HasConversion<string>();

    modelBuilder.Entity<HoneypotEvent>()
        .HasIndex(h => h.AttackType);

    modelBuilder.Entity<HoneypotEvent>()
        .HasOne(h => h.Case)
        .WithMany(c => c.Events)
        .HasForeignKey(h => h.CaseId)
        .OnDelete(DeleteBehavior.SetNull);

    // Evidence configuration
    modelBuilder.Entity<Evidence>()
        .HasIndex(e => e.SHA256Hash);

    modelBuilder.Entity<Evidence>()
        .HasOne(e => e.HoneypotEvent)
        .WithMany()
        .HasForeignKey(e => e.HoneypotEventId)
        .OnDelete(DeleteBehavior.Restrict);

    // ChainOfCustodyLog configuration
    modelBuilder.Entity<ChainOfCustodyLog>()
        .HasOne(l => l.Evidence)
        .WithMany(e => e.CustodyLogs)
        .HasForeignKey(l => l.EvidenceId)
        .OnDelete(DeleteBehavior.Restrict);

    base.OnModelCreating(modelBuilder);
    modelBuilder.Entity<ChainOfCustodyLog>()
        .HasIndex(c => c.SequenceNumber)
        .IsUnique();
}

    }
}
