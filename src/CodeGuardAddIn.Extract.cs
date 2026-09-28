using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CodeGuard.Native;

namespace CodeGuard;

public sealed partial class CodeGuardAddIn
{
    // ИзвлечьДанные(СертификатСервера, Ключ = "", Пароль = "") — продукт как ДвоичныеДанные; на диск ничего не
    // пишется (обработка подключается через временное хранилище: ВнешниеОбработки.Подключить). Успех берёт
    // аренду подключения; ошибка — Неопределено, причина в ПоследняяОшибка.
    private bool ExtractData(ref TVariant ret, Span<TVariant> args)
    {
        if (args.Length < 1)
            return Fail("ИзвлечьДанные: ожидаются параметры (СертификатСервера[, Ключ[, Пароль]])");

        byte[] content;
        try
        {
            content = FetchProduct(args);
        }
        catch (Exception ex)
        {
            _lastError = Describe(ex);
            Platform.SetEmpty(ref ret);
            return true;
        }

        try
        {
            return Platform.SetBlob(ref ret, content) || Fail("Не удалось выделить память под результат");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    // Сброс состояния, аренда, содержимое продукта (обнуляет вызывающий)
    private byte[] FetchProduct(Span<TVariant> args)
    {
        _lastError = string.Empty;
        _cancelled = false;
        _fileName = string.Empty;
        _expires = null;
        _maxConnections = 0;
        _licensedTo = string.Empty;

        var password = args.Length > 2 ? Platform.GetString(args[2]) : string.Empty;
        return args.Length > 1
            ? ExtractCore(args[0], args[1], password)
            : ExtractCore(args[0], default, password);
    }

    private byte[] ExtractCore(in TVariant serverArg, in TVariant keyArg, string password)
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

            return response.Content; // расшифрованное содержимое — вызывающий обнуляет его после использования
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
        _lastError = string.Empty;
        var active = false;
        if (_leaseId != null && _leaseServer != null && _leaseServerCertificate != null && _leaseClientCertificate != null)
        {
            try
            {
                var lease = LicenseClient.Renew(_leaseServer, _leaseServerCertificate, _leaseClientCertificate, _leaseId);
                if (lease.Granted)
                {
                    active = true;
                }
                else
                {
                    _lastError = "Сервер лицензий отказал: " + lease.Reason;
                    EndLease(release: false); // аренда потеряна — нужен повторный Извлечь
                }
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

    // ПодхватитьАренду(ИдентификаторАренды, СертификатСервера) — взять аренду, выданную другому объекту (например,
    // в прошлом серверном вызове того же сеанса 1С), чтобы продлить или освободить её. Сеть не используется —
    // действительность аренды сервер сверит при ПродлитьЛицензию. Клиентский ключ берётся по ОтпечатокСертификата:
    // продлить и освободить аренду сервер разрешает только тому сертификату, на который она выдана.
    // Истина — аренда подхвачена; Ложь — причина в ПоследняяОшибка.
    private bool AttachLease(ref TVariant ret, Span<TVariant> args)
    {
        if (args.Length < 2)
            return Fail("ПодхватитьАренду: ожидаются параметры (ИдентификаторАренды, СертификатСервера)");

        _lastError = string.Empty;
        var attached = false;
        try
        {
            var leaseId = Platform.GetString(args[0]).Trim();
            if (leaseId.Length == 0)
                throw new ArgumentException("Не передан ИдентификаторАренды");
            if (_licenseServer.Length == 0)
                throw new InvalidOperationException("Не задан СерверЛицензий");
            if (_thumbprint.Length == 0)
                throw new InvalidOperationException("Не задан ОтпечатокСертификата (аренду продлевает только сертификат, на который она выдана)");

            X509Certificate2? serverCertificate = ReadServerCertificate(args[1]);
            X509Certificate2? clientCertificate = null;
            try
            {
                clientCertificate = CertificateStore.FindByThumbprint(_thumbprint)
                    ?? throw new CryptographicException("Сертификат с отпечатком " + _thumbprint + " и закрытым ключом не найден в хранилище My");

                // Прежняя аренда объекта освобождается, как при Извлечь; ту же самую — только отпускаем
                EndLease(release: _leaseId != leaseId);
                _leaseId = leaseId;
                _leaseServer = _licenseServer;
                _leaseServerCertificate = serverCertificate;
                _leaseClientCertificate = clientCertificate;
                serverCertificate = null; // владение перешло аренде
                clientCertificate = null;
                attached = true;
            }
            finally
            {
                serverCertificate?.Dispose();
                clientCertificate?.Dispose();
            }
        }
        catch (Exception ex)
        {
            _lastError = Describe(ex);
        }

        Platform.SetBool(ref ret, attached);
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
}
