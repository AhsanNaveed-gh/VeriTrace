using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using VeriTrace.Domain.Entities;
using VeriTrace.Domain.Interfaces;
using VeriTrace.Infrastructure.Data;
using VeriTrace.Infrastructure.Services;

namespace VeriTrace.API.Controllers;

[ApiController]
[Route("api/v1/evidence")]
[Authorize]
public class EvidenceController : ControllerBase
{
    private readonly VeriTraceAppDbContext _db;
    private readonly IHashService _hashService;
    private readonly ISignatureService _signatureService;
    private readonly IBlockchainAnchorService _blockchainAnchorService;
    private readonly ForensicPdfReportService _pdfReportService;

    public EvidenceController(
        VeriTraceAppDbContext db,
        IHashService hashService,
        ISignatureService signatureService,
        IBlockchainAnchorService blockchainAnchorService,
        ForensicPdfReportService pdfReportService)
    {
        _db = db;
        _hashService = hashService;
        _signatureService = signatureService;
        _blockchainAnchorService = blockchainAnchorService;
        _pdfReportService = pdfReportService;
    }

    [HttpGet("{id}/pdf")]
    public async Task<IActionResult> DownloadPdf(Guid id)
    {
        var evidence = await _db.Evidences
            .Include(e => e.HoneypotEvent)
            .Include(e => e.CustodyLogs)
            .FirstOrDefaultAsync(e => e.Id == id);

        if (evidence == null) return NotFound();
        if (evidence.HoneypotEvent == null)
            return BadRequest("Evidence does not have an associated honeypot event.");

        var evt = evidence.HoneypotEvent;
        var orderedLogs = evidence.CustodyLogs.OrderBy(l => l.SequenceNumber).ToList();
        var firstLog = orderedLogs.FirstOrDefault();

        var recomputedHash = _hashService.ComputeSha256(evidence.RawData);
        var hashMatches = string.Equals(recomputedHash, evidence.SHA256Hash, StringComparison.OrdinalIgnoreCase);
        var sigMatches = _signatureService.VerifyHexHash(
            evidence.SHA256Hash,
            evidence.DigitalSignatureBase64,
            evidence.SignerPublicKeySpkiBase64
        );

        var pdfBytes = _pdfReportService.GenerateReport(new ForensicPdfModel(
            ChainIndex: firstLog?.SequenceNumber ?? 0,
            CapturedAtUtc: new DateTimeOffset(DateTime.SpecifyKind(evidence.CreatedAt, DateTimeKind.Utc)),
            SourceIp: evt.SourceIp,
            EndpointPath: evt.RequestPath,
            AttackType: evt.AttackType.ToString(),
            Severity: evt.Severity.ToString(),
            MitreTechniqueId: string.IsNullOrWhiteSpace(evidence.MitreTechniqueId) ? "T1190" : evidence.MitreTechniqueId,
            MitreTechniqueName: string.IsNullOrWhiteSpace(evidence.MitreTechniqueName) ? "Exploit Public-Facing Application" : evidence.MitreTechniqueName,
            Payload: evt.RequestBody,
            PreviousHash: firstLog?.PreviousHash ?? new string('0', 64),
            CurrentHash: firstLog?.CurrentHash ?? evidence.SHA256Hash,
            SignatureBase64: evidence.DigitalSignatureBase64,
            PublicKeySpkiBase64: evidence.SignerPublicKeySpkiBase64,
            IsSignatureValid: hashMatches && sigMatches,
            IsChainLinkValid: hashMatches,
            BlockchainNetwork: evidence.BlockchainNetwork,
            BlockchainTxHash: evidence.BlockchainTxHash
        ));

        return File(pdfBytes, "application/pdf", $"VeriTrace_Evidence_{id}.pdf");
    }

    [HttpGet("all")]
    public async Task<IActionResult> GetAllEvidence()
    {
        var evidenceList = await _db.Evidences
            .Include(e => e.HoneypotEvent)
            .OrderByDescending(e => e.CreatedAt)
            .Select(e => new
            {
                e.Id,
                Sha256Hash = e.SHA256Hash,
                e.CreatedAt,
                AttackType = e.HoneypotEvent != null ? e.HoneypotEvent.AttackType.ToString() : "SuspiciousProbe",
                Severity = e.HoneypotEvent != null ? e.HoneypotEvent.Severity.ToString() : "Medium",
                e.MitreTechniqueId,
                e.MitreTechniqueName,
                SourceIp = e.HoneypotEvent != null ? e.HoneypotEvent.SourceIp : "Unknown",
                RequestPath = e.HoneypotEvent != null ? e.HoneypotEvent.RequestPath : "Unknown",
                RequestBody = e.HoneypotEvent != null ? e.HoneypotEvent.RequestBody : string.Empty,
                IsSigned = !string.IsNullOrEmpty(e.DigitalSignatureBase64),
                e.BlockchainTxHash,
                e.BlockchainNetwork
            })
            .ToListAsync();

        return Ok(evidenceList);
    }

    // REAL EXTERNAL BLOCKCHAIN ANCHORING (Replaces local blockchain_anchor.txt)
    [HttpPost("anchor-integrity")]
    public async Task<IActionResult> AnchorChainHead(CancellationToken cancellationToken)
    {
        var lastLog = await _db.ChainOfCustodyLogs
            .OrderByDescending(l => l.SequenceNumber)
            .FirstOrDefaultAsync(cancellationToken);

        if (lastLog == null)
            return BadRequest(new { message = "No evidence chain entries available to anchor." });

        var receipt = await _blockchainAnchorService.AnchorDigestAsync(lastLog.CurrentHash, cancellationToken);

        var evidence = await _db.Evidences.FindAsync([lastLog.EvidenceId], cancellationToken);
        if (evidence != null)
        {
            evidence.BlockchainTxHash = receipt.TransactionHash;
            evidence.BlockchainNetwork = receipt.Network;
            evidence.BlockchainAnchoredAtUtc = receipt.AnchoredAtUtc.UtcDateTime;
            await _db.SaveChangesAsync(cancellationToken);
        }

        return Ok(new
        {
            message = "Chain head digest anchored to external blockchain.",
            anchoredDigest = receipt.AnchoredDigestHex,
            transactionHash = receipt.TransactionHash,
            network = receipt.Network,
            anchoredAtUtc = receipt.AnchoredAtUtc
        });
    }

    // INDEPENDENT VERIFICATION: Checks SHA-256 hash + ECDSA digital signature
    [HttpGet("{id}/verify")]
    public async Task<IActionResult> Verify(Guid id)
    {
        var evidence = await _db.Evidences.FindAsync(id);
        if (evidence == null) return NotFound();

        var recomputedHash = _hashService.ComputeSha256(evidence.RawData);
        bool hashValid = string.Equals(recomputedHash, evidence.SHA256Hash, StringComparison.OrdinalIgnoreCase);
        bool signatureValid = _signatureService.VerifyHexHash(
            evidence.SHA256Hash,
            evidence.DigitalSignatureBase64,
            evidence.SignerPublicKeySpkiBase64
        );
        bool isAuthentic = hashValid && signatureValid;

        await using var tx = await _db.Database.BeginTransactionAsync();
        // 3. Transaction-scoped advisory lock serializes chain-head appends under burst concurrency
        await _db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(987654321);");

        var lastLog = await _db.ChainOfCustodyLogs
            .OrderByDescending(l => l.SequenceNumber)
            .FirstOrDefaultAsync();
            
        var nextSeq = (lastLog?.SequenceNumber ?? 0) + 1;
        var previousHash = lastLog?.CurrentHash ?? new string('0', 64);
        var nowUtc = DateTime.UtcNow;
        var currentHash = _hashService.ComputeSha256($"{nextSeq}|{previousHash}|{evidence.SHA256Hash}|Verified|{nowUtc:O}");

        _db.ChainOfCustodyLogs.Add(new ChainOfCustodyLog
        {
            SequenceNumber = nextSeq,
            EvidenceId = evidence.Id,
            Action = "Verified",
            PerformedBy = User.Identity?.Name ?? "Auditor",
            Timestamp = nowUtc,
            PreviousHash = previousHash,
            CurrentHash = currentHash,
            DigitalSignatureBase64 = _signatureService.SignHexHash(currentHash)
        });
        await _db.SaveChangesAsync();
        await tx.CommitAsync();

        return Ok(new
        {
            evidenceId = id,
            storedHash = evidence.SHA256Hash,
            recomputedHash,
            hashValid,
            signatureValid,
            blockchainTxHash = evidence.BlockchainTxHash,
            blockchainNetwork = evidence.BlockchainNetwork,
            status = isAuthentic ? "GREEN_CHECK (Authentic & Signed)" : "RED_MISMATCH (Tampered or Forged)"
        });
    }

    // FULL CHAIN AUDIT ENDPOINT FOR JUDGE / AUDITOR PORTAL
    [HttpGet("verify-chain")]
    public async Task<IActionResult> VerifyFullChain()
    {
        var logs = await _db.ChainOfCustodyLogs
            .OrderBy(l => l.SequenceNumber)
            .ToListAsync();

        var brokenLinks = new List<object>();
        string expectedPrev = new string('0', 64);

        foreach (var log in logs)
        {
            bool prevMatch = string.Equals(log.PreviousHash, expectedPrev, StringComparison.OrdinalIgnoreCase);
            bool sigValid = _signatureService.VerifyHexHash(
                log.CurrentHash,
                log.DigitalSignatureBase64,
                _signatureService.PublicKeySpkiBase64
            );

            if (!prevMatch || !sigValid)
            {
                brokenLinks.Add(new
                {
                    log.SequenceNumber,
                    log.EvidenceId,
                    PreviousHashValid = prevMatch,
                    SignatureValid = sigValid
                });
            }

            expectedPrev = log.CurrentHash;
        }

        return Ok(new
        {
            totalChainEntries = logs.Count,
            isChainIntact = brokenLinks.Count == 0,
            brokenLinks
        });
    }
}