using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using VeriTrace.Domain.Interfaces;

namespace VeriTrace.Infrastructure.Services;

public sealed class EcdsaSignatureService : ISignatureService, IDisposable
{
    private readonly ECDsa _ecdsa;

    public EcdsaSignatureService(IConfiguration configuration)
    {
        _ecdsa = ECDsa.Create();

        var pem = configuration["Signing:PrivateKeyPem"];
        if (!string.IsNullOrWhiteSpace(pem))
        {
            // Support single-line env vars with escaped \n
            var normalizedPem = pem.Replace("\\n", "\n");
            _ecdsa.ImportFromPem(normalizedPem);
        }
        else
        {
            // Fallback ephemeral P-256 key for local dev if env var isn't set yet
            _ecdsa.GenerateKey(ECCurve.NamedCurves.nistP256);
        }

        PublicKeySpkiBase64 = Convert.ToBase64String(_ecdsa.ExportSubjectPublicKeyInfo());
    }

    public string PublicKeySpkiBase64 { get; }

    public string SignHexHash(string sha256Hex)
    {
        var hashBytes = Convert.FromHexString(CleanHex(sha256Hex));
        var signature = _ecdsa.SignHash(hashBytes);
        return Convert.ToBase64String(signature);
    }

    public bool VerifyHexHash(string sha256Hex, string signatureBase64, string publicKeySpkiBase64)
    {
        if (string.IsNullOrWhiteSpace(sha256Hex) ||
            string.IsNullOrWhiteSpace(signatureBase64) ||
            string.IsNullOrWhiteSpace(publicKeySpkiBase64))
        {
            return false;
        }

        try
        {
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpkiBase64), out _);
            return verifier.VerifyHash(
                Convert.FromHexString(CleanHex(sha256Hex)),
                Convert.FromBase64String(signatureBase64)
            );
        }
        catch
        {
            return false;
        }
    }

    private static string CleanHex(string hex) =>
        hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? hex[2..].Trim() : hex.Trim();

    public void Dispose() => _ecdsa.Dispose();
}