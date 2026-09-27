using CodeGuard.Protection;

namespace CodeGuard.Setup;

/// <summary>
/// Действие установки: ключ сервера в TPM и сертификат на нём (LocalMachine\My) → шифрование полезной нагрузки
/// в products → черновик licenses.json с serverKeyId и activation.txt → регистрация и запуск службы.
/// Служба работает «не активированной», пока производитель не подпишет licenses.json (licenses.sig).
/// </summary>
internal static class Provision
{
    public static int Run(Options options, SetupLog log)
    {
        var installDir = options.Get("install-dir") ?? AppContext.BaseDirectory;
        var productsDir = Path.Combine(installDir, "products");
        Directory.CreateDirectory(productsDir);

        var serverExe = Path.Combine(installDir, "CodeGuard.LicenseServer.exe");
        if (!File.Exists(serverExe))
            return log.Fail("Не найден " + serverExe + " (файлы службы не установлены)");

        // Проверки введённых данных до каких-либо изменений в системе
        var expires = options.Get("expires");
        if (expires != null && !DateOnly.TryParseExact(expires, "yyyy-MM-dd", out _))
            return log.Fail("Срок действия лицензии должен быть в формате ГГГГ-ММ-ДД: " + expires);
        foreach (var (name, title) in new[] { ("payload", "Полезная нагрузка"), ("client-cer", "Клиентский сертификат") })
        {
            var path = options.Get(name);
            if (path == null || !File.Exists(path))
                return log.Fail(title + " не найден(а): " + (path ?? "(не указано)"));
        }

        // 1. Ключ сервера в TPM (без TPM установка не выполняется: ключ должен быть привязан к оборудованию)
        if (ServerCert.TpmUnavailableReason() is { } noTpm)
            return log.Fail(noTpm + ". Сервер лицензий ставится только на компьютер с TPM 2.0 — ключ сервера привязывается к оборудованию.");

        var subject = options.Get("subject") ?? "CN=CodeGuard License Server";
        var years = int.TryParse(options.Get("cert-years"), out var y) && y > 0 ? y : 10;
        var keyName = options.Get("key-name") ?? ServerCert.DefaultKeyName;
        using var publicCert = ServerCert.EnsureInTpm(keyName, subject, years, out var certCreated);
        var thumbprint = publicCert.Thumbprint;
        var serverKeyId = Convert.ToHexString(PayloadFormat.KeyIdOf(publicCert));
        log.Info((certCreated ? "Создан ключ сервера в TPM и сертификат " : "Используется существующий ключ сервера в TPM, сертификат ") +
            publicCert.Subject + ", отпечаток " + thumbprint + ", KeyId " + serverKeyId);

        var serverCer = Path.Combine(installDir, "server.cer");
        File.WriteAllBytes(serverCer, publicCert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Cert));
        log.Info("Открытый сертификат сервера — server.cer (раздайте клиентам для параметра СертификатСервера)");

        // 2. Шифрование полезной нагрузки
        var product = options.Require("product");
        if (!IsValidProductName(product))
            return log.Fail("Недопустимое имя продукта: " + product);

        var payloadPath = options.Require("payload");
        if (!File.Exists(payloadPath))
            return log.Fail("Полезная нагрузка не найдена: " + payloadPath);

        var fileName = options.Get("file-name") ?? Path.GetFileName(payloadPath);
        var content = File.ReadAllBytes(payloadPath);
        var encrypted = PayloadFormat.Encrypt(content, fileName, publicCert);
        var productPath = Path.Combine(productsDir, product + ".cgp");
        File.WriteAllBytes(productPath, encrypted);
        log.Info("Продукт зашифрован: " + productPath + " (" + encrypted.Length + " байт, файл у клиента: " + fileName + ")");

        // 3. Черновик лицензий (serverKeyId уже вписан) — вступает в силу после подписи производителя
        var licensesPath = Path.Combine(installDir, "licenses.json");
        var signaturePath = Path.ChangeExtension(licensesPath, ".sig");
        var clientCer = options.Require("client-cer");
        var keyId = LicenseFileWriter.ClientKeyId(clientCer);
        var maxConnections = int.TryParse(options.Get("max-connections"), out var mc) && mc >= 0 ? mc : 0;

        if (LicenseFileWriter.IsSignedFor(licensesPath, serverKeyId))
        {
            // Переустановка на той же машине: подписанный файл для этого ключа уже на месте — не трогаем
            log.Info("Подписанный файл лицензий для этого сервера уже на месте — оставлен без изменений");
        }
        else
        {
            File.Delete(signaturePath);
            LicenseFileWriter.WriteInitial(licensesPath, serverKeyId, keyId, options.Get("licensed-to") ?? string.Empty,
                options.Get("expires"), maxConnections, product);
            log.Info("Черновик лицензий записан в licenses.json: клиент KeyId " + keyId + ", подключений " +
                (maxConnections == 0 ? "без ограничения" : maxConnections.ToString()) + ". Нужна подпись производителя.");
        }

        LicenseFileWriter.WriteActivation(Path.Combine(installDir, "activation.txt"), serverKeyId, thumbprint, licensesPath);

        // 4. Служба
        var serviceName = options.Get("service-name") ?? "CodeGuardLicense";
        var displayName = options.Get("display-name") ?? "CodeGuard License Server";
        var port = int.TryParse(options.Get("port"), out var p) && p is > 0 and < 65536 ? p : 9773;
        var bindAny = options.Get("bind-any") is { } b && b is "1" or "true";

        var command = "\"" + serverExe + "\"" +
            " --cert-thumbprint " + thumbprint +
            " --licenses \"" + licensesPath + "\"" +
            " --products \"" + productsDir + "\"" +
            " --port " + port +
            (bindAny ? " --bind-any" : string.Empty);

        // Служба под виртуальной учётной записью (наименьшие права), а не LocalSystem; можно отключить --local-system 1
        var underLocalSystem = options.Get("local-system") is "1" or "true";
        var account = underLocalSystem ? null : "NT SERVICE\\" + serviceName;

        WindowsService.Install(serviceName, displayName,
            "Сервер лицензий CodeGuard: выдаёт защищённые продукты клиентам по взаимному TLS.", command, account);
        log.Info("Служба " + serviceName + " зарегистрирована (порт " + port + (bindAny ? ", все интерфейсы" : ", только localhost") +
            ", учётная запись " + (account ?? "LocalSystem") + ")");

        if (account != null)
        {
            // Виртуальная учётка создана вместе со службой — теперь выдаём ей ровно нужный доступ
            var sid = (System.Security.Principal.SecurityIdentifier)new System.Security.Principal.NTAccount(account)
                .Translate(typeof(System.Security.Principal.SecurityIdentifier));
            ServerCert.GrantKeyAccess(keyName, sid);
            GrantRead(installDir, sid);                                 // exe, licenses.json, products, server.cer
            GrantModify(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CodeGuard", "state"), sid);
            log.Info("Учётной записи " + account + " выдан доступ к ключу TPM, каталогу установки и каталогу состояния");
        }

        WindowsService.Start(serviceName, TimeSpan.FromSeconds(30));
        log.Info("Служба " + serviceName + " запущена");
        return 0;
    }

    private static void GrantRead(string path, System.Security.Principal.SecurityIdentifier sid) =>
        Grant(path, sid, System.Security.AccessControl.FileSystemRights.ReadAndExecute);

    private static void GrantModify(string path, System.Security.Principal.SecurityIdentifier sid)
    {
        Directory.CreateDirectory(path);
        Grant(path, sid, System.Security.AccessControl.FileSystemRights.Modify);
    }

    private static void Grant(string path, System.Security.Principal.SecurityIdentifier sid,
        System.Security.AccessControl.FileSystemRights rights)
    {
        var info = new DirectoryInfo(path);
        var security = info.GetAccessControl();
        security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(sid, rights,
            System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
            System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
        info.SetAccessControl(security);
    }

    private static bool IsValidProductName(string product) =>
        product.Length is > 0 and <= 128
        && product.All(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_')
        && product.Trim('.').Length > 0;
}
