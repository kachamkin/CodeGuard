using System.Security.Cryptography;
using System.Text;
using CodeGuard.LicenseServer.Licensing;

namespace CodeGuard.LicenseServer;

public sealed partial class LicenseListenerService
{
    private const int MaxLine = 4096;

    private async Task ServeAsync(Stream stream, string keyId, string? clientCertError, string remote, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            var line = await ReadLineAsync(stream, token);
            if (line == null)
                return;

            var parts = line.Split('\t');
            var now = DateTimeOffset.Now;
            switch (parts[0].ToUpperInvariant())
            {
                case "GET" when parts.Length >= 3:
                    await GetAsync(stream, keyId, clientCertError, parts[1], parts[2], remote, now, token);
                    break;
                case "RENEW" when parts.Length >= 2:
                    await WriteLineAsync(stream, Format(leases.Renew(parts[1], keyId, now)), token);
                    break;
                case "RELEASE" when parts.Length >= 2:
                    leases.Release(parts[1], keyId);
                    await WriteLineAsync(stream, "OK", token);
                    break;
                default:
                    await WriteLineAsync(stream, "ERR\tНеверный запрос", token);
                    break;
            }
        }
    }

    private async Task GetAsync(Stream stream, string keyId, string? clientCertError, string product, string clientId,
        string remote, DateTimeOffset now, CancellationToken token)
    {
        if (clientCertError != null)
        {
            logger.LogWarning("{Remote}: отказ — {Error}", remote, clientCertError);
            await WriteLineAsync(stream, "DENY\t" + Clean(clientCertError), token);
            return;
        }

        if (licenses.ActivationError != null)
        {
            await WriteLineAsync(stream, "DENY\tСервер лицензий не активирован", token);
            return;
        }

        if (state.ClockError != null)
        {
            logger.LogWarning("{Remote}: отказ — {Error}", remote, state.ClockError);
            await WriteLineAsync(stream, "DENY\tСистемное время сервера недостоверно", token);
            return;
        }

        var license = licenses.Find(keyId);
        if (license == null)
        {
            logger.LogWarning("{Remote}: нет лицензии для KeyId {KeyId}", remote, keyId);
            await WriteLineAsync(stream, "DENY\tНет лицензии для этого сертификата", token);
            return;
        }

        if (!license.AllowsProduct(product))
        {
            await WriteLineAsync(stream, "DENY\t" + Clean("Лицензия не распространяется на продукт " + product), token);
            return;
        }

        ProductContent? content;
        try
        {
            content = products.Open(product);
        }
        catch (Exception ex)
        {
            logger.LogError("Продукт {Product} не расшифрован: {Error}", product, ex.Message);
            await WriteLineAsync(stream, "ERR\tПродукт недоступен на сервере", token);
            return;
        }

        if (content == null)
        {
            await WriteLineAsync(stream, "DENY\t" + Clean("Продукт не найден: " + product), token);
            return;
        }

        try
        {
            var lease = leases.Acquire(keyId, clientId, now);
            if (!lease.Granted)
            {
                await WriteLineAsync(stream, Format(lease), token);
                return;
            }

            var header = string.Join('\t', Format(lease),
                license.Expires?.ToString("yyyy-MM-dd") ?? string.Empty,
                Clean(license.LicensedTo),
                Clean(content.FileName),
                content.Content.Length);
            await WriteLineAsync(stream, header, token);
            await stream.WriteAsync(content.Content, token);
            await stream.FlushAsync(token);

            logger.LogInformation("{Remote}: выдан {Product} ({LicensedTo}), аренда {Active}/{Max}",
                remote, product, license.LicensedTo, lease.Active, lease.Max);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content.Content);
        }
    }

    private static string Format(LeaseResult result)
    {
        if (!result.Granted)
            return "DENY\t" + Clean(result.Reason);

        var ttl = (int)Math.Max(1, (result.Expires - DateTimeOffset.Now).TotalSeconds);
        return string.Join('\t', "OK", result.LeaseId, ttl, result.Active, result.Max);
    }

    private static string Clean(string value) => value.Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' ');

    private static async Task WriteLineAsync(Stream stream, string line, CancellationToken token)
    {
        await stream.WriteAsync(Encoding.UTF8.GetBytes(line + "\n"), token);
        await stream.FlushAsync(token);
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken token)
    {
        var buffer = new List<byte>(128);
        var one = new byte[1];
        while (true)
        {
            if (await stream.ReadAsync(one, token) == 0)
                return buffer.Count == 0 ? null : Encoding.UTF8.GetString(buffer.ToArray());
            if (one[0] == (byte)'\n')
                return Encoding.UTF8.GetString(buffer.ToArray());
            if (one[0] != (byte)'\r')
                buffer.Add(one[0]);
            if (buffer.Count > MaxLine)
                throw new IOException("Слишком длинная строка запроса");
        }
    }
}
