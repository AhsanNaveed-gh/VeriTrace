using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using VeriTrace.Domain.Interfaces;

namespace VeriTrace.Infrastructure.Services; 

public class HashService : IHashService
{
    private readonly JsonSerializerOptions _serializerOptions;

    public HashService()
    {
        _serializerOptions = new JsonSerializerOptions
        {
            WriteIndented = false,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };
    }

    public string ComputeSha256(string input)
    {
        if (input == null) throw new ArgumentNullException(nameof(input));

        byte[] inputBytes = Encoding.UTF8.GetBytes(input);
        byte[] hashBytes = SHA256.HashData(inputBytes);

        return Convert.ToHexString(hashBytes).ToLowerInvariant();
    }

    public string ComputeSha256<T>(T obj)
    {
        if (obj == null) throw new ArgumentNullException(nameof(obj));

        string jsonString = JsonSerializer.Serialize(obj, _serializerOptions);
        return ComputeSha256(jsonString);
    }
}