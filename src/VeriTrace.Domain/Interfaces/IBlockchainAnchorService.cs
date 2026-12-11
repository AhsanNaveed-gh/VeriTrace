namespace VeriTrace.Domain.Interfaces;

public sealed record BlockchainAnchorReceipt(
    string TransactionHash,
    string Network,
    string AnchoredDigestHex,
    DateTimeOffset AnchoredAtUtc
);

public interface IBlockchainAnchorService
{
    Task<BlockchainAnchorReceipt> AnchorDigestAsync(string sha256Hex, CancellationToken cancellationToken = default);
}