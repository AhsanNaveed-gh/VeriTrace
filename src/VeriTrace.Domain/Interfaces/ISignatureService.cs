namespace VeriTrace.Domain.Interfaces;

public interface ISignatureService
{
    string PublicKeySpkiBase64 { get; }
    string SignHexHash(string sha256Hex);
    bool VerifyHexHash(string sha256Hex, string signatureBase64, string publicKeySpkiBase64);
}