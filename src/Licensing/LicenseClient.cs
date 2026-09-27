using System.Globalization;
using System.Security.Cryptography.X509Certificates;

namespace CodeGuard;

/// <summary>Ответ на продление аренды.</summary>
internal sealed record LeaseResponse(bool Granted, string? LeaseId, int TtlSeconds, int Active, int Max, string Reason);

/// <summary>Ответ на выдачу продукта: условия лицензии, аренда и содержимое файла.</summary>
internal sealed record FetchResponse(LeaseResponse Lease, DateOnly? Expires, string LicensedTo, string FileName, byte[] Content);

/// <summary>Клиент сервера лицензий: только взаимный TLS, протокол — в README сервера.</summary>
internal static partial class LicenseClient
{
    private const int MaxContentLength = 512 * 1024 * 1024;

    public static FetchResponse Fetch(string server, X509Certificate2 serverCertificate, X509Certificate2 clientCertificate,
        string product, string clientId)
    {
        using var connection = Connect(server, serverCertificate, clientCertificate);
        WriteLine(connection.Stream, "GET\t" + Clean(product) + "\t" + Clean(clientId));

        var parts = ReadLine(connection.Stream).Split('\t');
        var lease = ParseLease(parts);
        if (!lease.Granted)
            return new FetchResponse(lease, null, string.Empty, string.Empty, Array.Empty<byte>());

        if (parts.Length < 9 || !int.TryParse(parts[8], out var length) || length < 0 || length > MaxContentLength)
            throw new IOException("Неверный ответ сервера лицензий");

        DateOnly? expires = DateOnly.TryParseExact(parts[5], "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out var day) ? day : null;

        var content = new byte[length];
        connection.Stream.ReadExactly(content);
        return new FetchResponse(lease, expires, parts[6], parts[7], content);
    }

    public static LeaseResponse Renew(string server, X509Certificate2 serverCertificate, X509Certificate2 clientCertificate, string leaseId)
    {
        using var connection = Connect(server, serverCertificate, clientCertificate);
        WriteLine(connection.Stream, "RENEW\t" + Clean(leaseId));
        return ParseLease(ReadLine(connection.Stream).Split('\t'));
    }

    /// <summary>Освобождение best-effort: при ошибке сервер сам снимет аренду по TTL.</summary>
    public static void Release(string server, X509Certificate2 serverCertificate, X509Certificate2 clientCertificate, string leaseId)
    {
        try
        {
            using var connection = Connect(server, serverCertificate, clientCertificate);
            WriteLine(connection.Stream, "RELEASE\t" + Clean(leaseId));
            ReadLine(connection.Stream);
        }
        catch
        {
        }
    }
}
