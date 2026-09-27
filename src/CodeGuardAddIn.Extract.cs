using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CodeGuard.Native;

namespace CodeGuard;

public sealed partial class CodeGuardAddIn
{
    // Извлечь(СертификатСервера, Ключ = "", Пароль = "")
    private bool Extract(ref TVariant ret, Span<TVariant> args)
    {
        if (args.Length < 1)
            return Fail("Извлечь: ожидаются параметры (СертификатСервера[, Ключ[, Пароль]])");

        _lastError = string.Empty;
        _cancelled = false;
        _fileName = string.Empty;
        _expires = null;
        _maxConnections = 0;
        _licensedTo = string.Empty;

        string path;
        try
        {
            var password = args.Length > 2 ? Platform.GetString(args[2]) : string.Empty;
            path = args.Length > 1
                ? ExtractCore(args[0], args[1], password)
                : ExtractCore(args[0], default, password);
        }
        catch (Exception ex)
        {
            _lastError = Describe(ex);
            path = string.Empty;
        }

        return Platform.SetString(ref ret, path) || Fail("Не удалось выделить память под результат");
    }

    private string ExtractCore(in TVariant serverArg, in TVariant keyArg, string password)
    {
        if (_licenseServer.Length == 0)
            throw new InvalidOperationException("Не задан СерверЛицензий");
        if (_product.Length == 0)
            throw new InvalidOperationException("Не задан Продукт");

        EndLease();

        X509Certificate2? serverCertificate = ReadServerCertificate(serverArg);
        X509Certificate2? clientCertificate = null;
        try
        {
            clientCertificate = ResolveClientCertificate(keyArg, password);
            if (clientCertificate == null)
            {
                _cancelled = true;
                throw new OperationCanceledException("Ввод пароля отменён пользователем");
            }

            CheckValidity(clientCertificate);

            var response = LicenseClient.Fetch(_licenseServer, serverCertificate, clientCertificate, _product, _clientId);
            if (!response.Lease.Granted)
                throw new UnauthorizedAccessException("Сервер лицензий отказал: " + response.Lease.Reason);

            try
            {
                _fileName = response.FileName;
                _expires = response.Expires;
                _maxConnections = response.Lease.Max;
                _licensedTo = response.LicensedTo;

                _leaseId = response.Lease.LeaseId;
                _leaseServer = _licenseServer;
                _leaseServerCertificate = serverCertificate;
                _leaseClientCertificate = clientCertificate;
                serverCertificate = null; // владение перешло аренде
                clientCertificate = null;

                return WriteToTemp(response.FileName, response.Content);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(response.Content);
            }
        }
        finally
        {
            serverCertificate?.Dispose();
            clientCertificate?.Dispose();
        }
    }

    // ПродлитьЛицензию() — heartbeat. Истина, если аренда действует.
    private bool RenewLease(ref TVariant ret)
    {
        var active = false;
        if (_leaseId != null && _leaseServer != null && _leaseServerCertificate != null && _leaseClientCertificate != null)
        {
            try
            {
                if (LicenseClient.Renew(_leaseServer, _leaseServerCertificate, _leaseClientCertificate, _leaseId).Granted)
                    active = true;
                else
                    EndLease(release: false); // аренда потеряна — нужен повторный Извлечь
            }
            catch (Exception ex)
            {
                _lastError = Describe(ex);
            }
        }

        Platform.SetBool(ref ret, active);
        return true;
    }

    // ОсвободитьЛицензию() — вернуть слот серверу.
    private bool ReleaseLease(ref TVariant ret)
    {
        EndLease();
        Platform.SetBool(ref ret, true);
        return true;
    }

    private void EndLease(bool release = true)
    {
        if (release && _leaseId != null && _leaseServer != null && _leaseServerCertificate != null && _leaseClientCertificate != null)
            LicenseClient.Release(_leaseServer, _leaseServerCertificate, _leaseClientCertificate, _leaseId);

        _leaseId = null;
        _leaseServer = null;
        _leaseServerCertificate?.Dispose();
        _leaseServerCertificate = null;
        _leaseClientCertificate?.Dispose();
        _leaseClientCertificate = null;
    }

    /// <summary>Файл кладётся в собственный подкаталог %TEMP%\CodeGuard\, чтобы сохранить исходное имя без коллизий.</summary>
    private static string WriteToTemp(string fileName, byte[] content)
    {
        var name = Path.GetFileName(fileName);
        foreach (var invalid in Path.GetInvalidFileNameChars())
            name = name.Replace(invalid, '_');
        if (string.IsNullOrWhiteSpace(name))
            name = "product.bin";

        var directory = Path.Combine(Path.GetTempPath(), "CodeGuard", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);

        var path = Path.Combine(directory, name);
        File.WriteAllBytes(path, content);
        return path;
    }
}
