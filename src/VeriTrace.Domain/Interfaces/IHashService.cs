namespace VeriTrace.Domain.Interfaces;

public interface IHashService
{
    string ComputeSha256(string input);
    string ComputeSha256<T>(T obj);
}