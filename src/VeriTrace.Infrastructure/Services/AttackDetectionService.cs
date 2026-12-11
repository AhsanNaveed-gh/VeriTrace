using System.Net;
using System.Text.RegularExpressions;
using VeriTrace.Domain.Enums;

namespace VeriTrace.Infrastructure.Services;

public sealed record AttackClassificationResult(
    AttackType AttackType,
    Severity Severity,
    string MitreTechniqueId,
    string MitreTechniqueName,
    string MatchedRule
);

public sealed class AttackDetectionService
{
    private static readonly Regex BlockCommentRegex = new(@"/\*[\s\S]*?\*/", RegexOptions.Compiled);
    private static readonly Regex LineCommentRegex = new(@"--[^\r\n]*", RegexOptions.Compiled);

    private static readonly (string RuleName, Regex Pattern)[] SqliRules =
    [
        ("SQLi-UnionSelect", new(@"\bunion\s+(all\s+)?select\b", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("SQLi-TautologyQuote", new(@"'\s*or\s+['""]?\d+['""]?\s*=\s*['""]?\d+", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("SQLi-TautologyNumeric", new(@"\bor\s+1\s*=\s*1\b", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("SQLi-StackedQuery", new(@";\s*(drop|alter|create|insert|update|delete|truncate|exec|execute)\b", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("SQLi-TimeBased", new(@"\b(sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("SQLi-SchemaEnum", new(@"\b(information_schema|pg_catalog|sys\.tables|sqlite_master)\b", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("SQLi-BooleanExists", new(@"'\s*(and|or)\s+exists\s*\(", RegexOptions.Compiled | RegexOptions.IgnoreCase))
    ];

    public AttackClassificationResult Classify(string? path, string? queryString, string? body)
    {
        var cleanPath = (path ?? "/").Trim().ToLowerInvariant();
        var combined = $"{path ?? ""} {queryString ?? ""} {body ?? ""}";

        // Double URL-decode to catch %2527 -> %27 -> ' obfuscation
        var onceDecoded = WebUtility.UrlDecode(combined) ?? combined;
        var twiceDecoded = WebUtility.UrlDecode(onceDecoded) ?? onceDecoded;

        // Strip inline SQL comments (/**/) and -- comments before matching
        var withoutComments = LineCommentRegex.Replace(
            BlockCommentRegex.Replace(twiceDecoded, " "),
            " "
        );
        var normalized = Regex.Replace(withoutComments, @"\s+", " ").Trim().ToLowerInvariant();

        // 1. Critical Honeytoken / Decoy Tripwire
        if (cleanPath.Contains("internal-database-backup") ||
            cleanPath.Contains("db-dump") ||
            cleanPath.Contains("secrets") ||
            cleanPath.Contains(".env"))
        {
            return new AttackClassificationResult(
                AttackType: AttackType.Honeytoken,
                Severity: Severity.Critical,
                MitreTechniqueId: "T1530",
                MitreTechniqueName: "Data from Cloud Storage / Sensitive Repository Access",
                MatchedRule: "Honeytoken-Decoy-Endpoint"
            );
        }

        // 2. SQL Injection
        foreach (var (ruleName, pattern) in SqliRules)
        {
            if (pattern.IsMatch(normalized))
            {
                return new AttackClassificationResult(
                    AttackType: AttackType.SQLInjection,
                    Severity: Severity.High,
                    MitreTechniqueId: "T1190",
                    MitreTechniqueName: "Exploit Public-Facing Application",
                    MatchedRule: ruleName
                );
            }
        }

        // 3. BOLA / IDOR Object Enumeration
        if (Regex.IsMatch(cleanPath, @"/(accounts|users|orders|balances|invoices)/\d+"))
        {
            return new AttackClassificationResult(
                AttackType: AttackType.BOLA,
                Severity: Severity.High,
                MitreTechniqueId: "T1078",
                MitreTechniqueName: "Valid Accounts / Unauthorized Object Access",
                MatchedRule: "BOLA-NumericIdProbe"
            );
        }

        // 4. Deterministic fallback (prevents null/Unknown crashes)
        return new AttackClassificationResult(
            AttackType: AttackType.SuspiciousProbe,
            Severity: Severity.Medium,
            MitreTechniqueId: "T1595",
            MitreTechniqueName: "Active Scanning",
            MatchedRule: "Generic-EndpointProbe"
        );
    }
}