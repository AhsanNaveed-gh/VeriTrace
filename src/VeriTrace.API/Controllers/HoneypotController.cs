using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using VeriTrace.Domain.Entities;
using VeriTrace.Domain.Enums;
using VeriTrace.Domain.Interfaces;
using VeriTrace.Infrastructure.Data;
using VeriTrace.Infrastructure.Services;

namespace VeriTrace.API.Controllers;

[ApiController]
[Route("api/v1")]
[EnableRateLimiting("HoneypotFloodGuard")]
public class HoneypotController : ControllerBase
{
    private readonly VeriTraceAppDbContext _db;
    private readonly IHashService _hashService;
    private readonly ISignatureService _signatureService;
    private readonly AttackDetectionService _detector;

    public HoneypotController(
        VeriTraceAppDbContext db,
        IHashService hashService,
        ISignatureService signatureService,
        AttackDetectionService detector)
    {
        _db = db;
        _hashService = hashService;
        _signatureService = signatureService;
        _detector = detector;
    }

    [HttpPost("honeypot/login")]
    public async Task<IActionResult> FakeLogin([FromBody] object? payload)
    {
        var bodyStr = payload is null ? string.Empty : JsonSerializer.Serialize(payload);
        var detected = _detector.Classify(Request.Path, Request.QueryString.Value, bodyStr);

        // If payload contains SQLi (e.g. ' OR 1=1--), classify as SQLInjection; otherwise BruteForce
        var finalType = detected.AttackType == AttackType.SQLInjection
            ? AttackType.SQLInjection
            : AttackType.BruteForce;
        var finalSeverity = finalType == AttackType.SQLInjection ? Severity.Critical : Severity.High;
        var mitreId = finalType == AttackType.SQLInjection ? "T1190" : "T1110";
        var mitreName = finalType == AttackType.SQLInjection
            ? "Exploit Public-Facing Application"
            : "Brute Force";

        await LogAttackAsync(finalType, finalSeverity, mitreId, mitreName, payload ?? new { });
        return Unauthorized(new { message = "Invalid Credentials. Please try again." });
    }

    [HttpGet("honeypot/accounts/{id}/balance")]
    public async Task<IActionResult> FakeBalance(string id)
    {
        var detected = _detector.Classify(Request.Path, Request.QueryString.Value, id);
        var finalType = detected.AttackType == AttackType.SQLInjection
            ? AttackType.SQLInjection
            : AttackType.BOLA;

        await LogAttackAsync(
            finalType,
            Severity.High,
            finalType == AttackType.SQLInjection ? "T1190" : "T1078",
            finalType == AttackType.SQLInjection
                ? "Exploit Public-Facing Application"
                : "Valid Accounts / Unauthorized Object Access",
            new { accountID = id }
        );

        return Ok(new
        {
            accountID = id,
            balance = 1250000.50,
            currency = "PKR",
            accountHolder = "Sargodha Traders"
        });
    }

    [HttpGet("honeypot/events")]
    [DisableRateLimiting]
    public async Task<IActionResult> GetEvents()
    {
        var events = await _db.HoneypotEvents
            .OrderByDescending(e => e.Timestamp)
            .Take(100)
            .Select(e => new
            {
                e.Id,
                AttackType = e.AttackType.ToString(),
                Severity = e.Severity.ToString(),
                e.SourceIp,
                e.RequestPath,
                e.Timestamp,
                IsSealed = _db.Evidences.Any(ev => ev.HoneypotEventId == e.Id)
            })
            .ToListAsync();

        return Ok(events);
    }

    [HttpGet("honeypot/internal-database-backup")]
    public async Task<IActionResult> HoneytokenTrap()
    {
        await LogAttackAsync(
            AttackType.Honeytoken,
            Severity.Critical,
            "T1530",
            "Data from Cloud Storage / Sensitive Repository Access",
            new { file = "internal_backup.sql", alert = "Honeytoken tripwire triggered" }
        );

        return Ok(new { status = "Download started...", size = "4.2 GB", file = "internal_backup.sql" });
    }

    [HttpGet("honeypot/search")]
    public async Task<IActionResult> FakeSearch([FromQuery] string? q)
    {
        var detected = _detector.Classify(Request.Path, Request.QueryString.Value, q);

        await LogAttackAsync(
            detected.AttackType,
            detected.Severity,
            detected.MitreTechniqueId,
            detected.MitreTechniqueName,
            new { Query = q ?? string.Empty, MatchedRule = detected.MatchedRule }
        );

        return Ok(new { query = q, results = new[] { "No Results Found." } });
    }

    private async Task LogAttackAsync(
        AttackType type,
        Severity severity,
        string mitreId,
        string mitreName,
        object payload)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
        var headersJson = JsonSerializer.Serialize(
            Request.Headers.ToDictionary(h => h.Key, h => h.Value.ToString())
        );
        var bodyJson = JsonSerializer.Serialize(payload);
        var capturedUtc = DateTime.UtcNow;

        await using var tx = await _db.Database.BeginTransactionAsync();

        // 1. Save HoneypotEvent
        var evt = new HoneypotEvent
        {
            SourceIp = ipAddress,
            HttpMethod = Request.Method,
            RequestPath = Request.Path,
            RequestHeaders = headersJson,
            RequestBody = bodyJson,
            AttackType = type,
            Severity = severity,
            Timestamp = capturedUtc
        };
        _db.HoneypotEvents.Add(evt);
        await _db.SaveChangesAsync();

        // 2. Canonical Deterministic Payload for Hashing & ECDSA Signing
        var canonicalEvidenceObject = new
        {
            honeypotEventId = evt.Id,
            timestampUtc = capturedUtc.ToString("O"),
            sourceIp = evt.SourceIp,
            httpMethod = evt.HttpMethod,
            requestPath = evt.RequestPath,
            requestBody = evt.RequestBody,
            attackType = evt.AttackType.ToString(),
            severity = evt.Severity.ToString(),
            mitreTechniqueId = mitreId
        };
        var rawData = JsonSerializer.Serialize(canonicalEvidenceObject);
        var sha256Hash = _hashService.ComputeSha256(rawData);
        var evidenceSig = _signatureService.SignHexHash(sha256Hash);

        var evidence = new Evidence
        {
            HoneypotEventId = evt.Id,
            RawData = rawData,
            SHA256Hash = sha256Hash,
            DigitalSignatureBase64 = evidenceSig,
            SignerPublicKeySpkiBase64 = _signatureService.PublicKeySpkiBase64,
            MitreTechniqueId = mitreId,
            MitreTechniqueName = mitreName,
            CreatedAt = capturedUtc
        };
        _db.Evidences.Add(evidence);

        // 3. Row-locked Chain-of-Custody append (prevents concurrent race conditions)
       // 3. Transaction-scoped advisory lock serializes chain-head appends under burst concurrency
        await _db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(987654321);");

        var lastLog = await _db.ChainOfCustodyLogs
            .OrderByDescending(l => l.SequenceNumber)
            .FirstOrDefaultAsync();
            
        var nextSeq = (lastLog?.SequenceNumber ?? 0) + 1;
        var previousHash = lastLog?.CurrentHash ?? new string('0', 64);
        var linkTimestamp = DateTime.UtcNow;
        var currentHash = _hashService.ComputeSha256(
            $"{nextSeq}|{previousHash}|{sha256Hash}|Auto-Sealed|{linkTimestamp:O}"
        );
        var linkSignature = _signatureService.SignHexHash(currentHash);

        _db.ChainOfCustodyLogs.Add(new ChainOfCustodyLog
        {
            SequenceNumber = nextSeq,
            EvidenceId = evidence.Id,
            Action = "Auto-Sealed",
            PerformedBy = "System",
            Timestamp = linkTimestamp,
            PreviousHash = previousHash,
            CurrentHash = currentHash,
            DigitalSignatureBase64 = linkSignature
        });

        await _db.SaveChangesAsync();
        await tx.CommitAsync();
    }
}