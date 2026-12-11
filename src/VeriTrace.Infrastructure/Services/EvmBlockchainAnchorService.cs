using Microsoft.Extensions.Configuration;
using Nethereum.Web3;
using Nethereum.Web3.Accounts;
using VeriTrace.Domain.Interfaces;

namespace VeriTrace.Infrastructure.Services;

public sealed class EvmBlockchainAnchorService : IBlockchainAnchorService
{
    private readonly string _rpcUrl;
    private readonly string _privateKey;
    private readonly string _networkName;

    public EvmBlockchainAnchorService(IConfiguration configuration)
    {
        _rpcUrl = configuration["Blockchain:RpcUrl"]
            ?? throw new InvalidOperationException("Blockchain:RpcUrl is not configured.");
        _privateKey = configuration["Blockchain:PrivateKey"]
            ?? throw new InvalidOperationException("Blockchain:PrivateKey is not configured.");
        _networkName = configuration["Blockchain:NetworkName"] ?? "sepolia";
    }

    public async Task<BlockchainAnchorReceipt> AnchorDigestAsync(
        string sha256Hex,
        CancellationToken cancellationToken = default)
    {
        var cleanHex = sha256Hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? sha256Hex[2..].Trim().ToLowerInvariant()
            : sha256Hex.Trim().ToLowerInvariant();

        if (cleanHex.Length != 64)
            throw new ArgumentException("SHA-256 digest must be 64 hex characters.", nameof(sha256Hex));

        var account = new Account(_privateKey);
        var web3 = new Web3(account, _rpcUrl);

        // Anchor ONLY the 32-byte SHA-256 digest in transaction input data (0 ETH self-transfer)
        var txInput = new Nethereum.RPC.Eth.DTOs.TransactionInput
        {
            From = account.Address,
            To = account.Address,
            Value = new Nethereum.Hex.HexTypes.HexBigInteger(0),
            Data = "0x" + cleanHex
        };

        var receipt = await web3.Eth.TransactionManager
            .SendTransactionAndWaitForReceiptAsync(txInput, cancellationToken);

        return new BlockchainAnchorReceipt(
            TransactionHash: receipt.TransactionHash,
            Network: _networkName,
            AnchoredDigestHex: "0x" + cleanHex,
            AnchoredAtUtc: DateTimeOffset.UtcNow
        );
    }
}