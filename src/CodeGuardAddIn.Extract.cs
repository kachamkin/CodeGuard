using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CodeGuard.Native;

namespace CodeGuard;

public sealed partial class CodeGuardAddIn
{
    // Извлечь(СертификатСервера, Ключ = "", Пароль = "") — продукт во временный файл; возвращает путь или ""
    private bool Extract(ref TVariant ret, Span<TVariant> args)
    {
        if (args.Length < 1)
            return Fail("Извлечь: ожидаются параметры (СертификатСервера[, Ключ[, Пароль]])");

        string path;
        try
        {
            var content = FetchProduct(args);
            try
            {
                path = WriteToTemp(_fileName, content);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(content);
            }
        }
        catch (Exception ex)
        {
            _lastError = Describe(ex);
            path = string.Empty;
        }

        return Platform.SetString(ref ret, path) || Fail("Не удалось выделить память под результат");
    }

    // ИзвлечьДанные(СертификатСервера, Ключ = "", Пароль = "") — продукт как ДвоичныеДанные, без файла на диске
    // (например, для ВнешниеОбработки.Подключить через временное хранилище). Аренда и свойства — как у Извлечь;
    // ошибка — Неопределено, причина в ПоследняяОшибка.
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

    // Общая часть Извлечь/ИзвлечьДанные: сброс состояния, аренда, содержимое продукта (обнуляет вызывающий)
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

    // Брошенные копии старше этого возраста (после сбоя/если 1С не удалила файл) убираются при следующем Извлечь.
    // Порог с запасом больше времени жизни любой обработки в сеансе, чтобы не удалить используемый файл.
    private static readonly TimeSpan StaleAfter = TimeSpan.FromHours(12);

    /// <summary>
    /// Файл кладётся в собственный подкаталог %TEMP%\CodeGuard\ (сохраняет имя без коллизий). Каталог CodeGuard
    /// ограничивается текущим пользователем, а брошенные старые копии удаляются — расшифрованные данные не
    /// накапливаются в общедоступном месте.
    /// </summary>
    private static string WriteToTemp(string fileName, byte[] content)
    {
        var name = Path.GetFileName(fileName);
        foreach (var invalid in Path.GetInvalidFileNameChars())
            name = name.Replace(invalid, '_');
        if (string.IsNullOrWhiteSpace(name))
            name = "product.bin";

        var root = Path.Combine(Path.GetTempPath(), "CodeGuard");
        CreateRestrictedRoot(root);
        CleanStale(root);

        var directory = Path.Combine(root, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);

        var path = Path.Combine(directory, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    /// <summary>Создаёт каталог CodeGuard с доступом только для текущего пользователя (best-effort).</summary>
    private static void CreateRestrictedRoot(string root)
    {
        if (Directory.Exists(root))
            return;

        try
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false); // убрать унаследованный широкий доступ
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            if (identity.User != null)
                security.AddAccessRule(new FileSystemAccessRule(identity.User,
                    FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));

            FileSystemAclExtensions.CreateDirectory(security, root);
        }
        catch
        {
            Directory.CreateDirectory(root); // не удалось задать ACL — каталог всё равно нужен (%TEMP% и так пер-пользователя)
        }
    }

    /// <summary>Удаляет подкаталоги CodeGuard старше StaleAfter (брошенные копии), не трогая свежие.</summary>
    private static void CleanStale(string root)
    {
        if (!Directory.Exists(root))
            return;

        var cutoff = DateTime.UtcNow - StaleAfter;
        try
        {
            foreach (var directory in Directory.EnumerateDirectories(root))
            {
                try
                {
                    if (Directory.GetLastWriteTimeUtc(directory) < cutoff)
                        Directory.Delete(directory, recursive: true);
                }
                catch
                {
                    // занят или нет прав — пропускаем
                }
            }
        }
        catch
        {
            // перечисление не удалось — не критично
        }
    }
}
