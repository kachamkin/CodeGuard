using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace CodeGuard.Pack;

/// <summary>
/// Ключ производителя (ECDSA P-256) и подпись файла лицензий сервера. Сервер принимает licenses.json только
/// с подписью этого ключа (licenses.sig рядом: Base64 ECDSA/SHA-256 над байтами файла) и только если
/// serverKeyId в файле совпадает с KeyId его сертификата. Закрытый ключ остаётся у производителя.
/// </summary>
internal static class VendorLicensing
{
    /// <summary>
    /// Новая пара ключей производителя. format=pem — vendor.key (PKCS#8 PEM); format=pfx — vendor.pfx с
    /// самоподписанным сертификатом ключа (пароль обязателен): его импортируют в хранилище неэкспортируемым
    /// и подписывают по отпечатку (sign-licenses --key-thumbprint), а сам PFX хранят как резервную копию.
    /// </summary>
    public static int NewVendorKey(string outputBase, string? password, string? format)
    {
        format = (format ?? "pem").Trim().ToLowerInvariant();
        if (format is not ("pem" or "pfx"))
            throw new ArgumentException("--format: pem или pfx");
        if (format == "pfx")
            return NewVendorPfx(outputBase, password);

        var keyPath = outputBase + ".key";
        if (File.Exists(keyPath))
            throw new InvalidOperationException(keyPath + " уже существует — не перезаписываю ключ производителя");

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privatePem = string.IsNullOrEmpty(password)
            ? key.ExportPkcs8PrivateKeyPem()
            : key.ExportEncryptedPkcs8PrivateKeyPem(password,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000));

        var directory = Path.GetDirectoryName(Path.GetFullPath(keyPath));
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        File.WriteAllText(keyPath, privatePem);
        File.WriteAllText(outputBase + ".pub", key.ExportSubjectPublicKeyInfoPem());

        Console.WriteLine("Создан ключ производителя (ECDSA P-256), отпечаток " + Fingerprint(key));
        Console.WriteLine("  " + outputBase + ".key — закрытый ключ: храните у себя, в поставку не включать"
            + (string.IsNullOrEmpty(password) ? " (без пароля)" : " (под паролем)"));
        Console.WriteLine("  " + outputBase + ".pub — открытый ключ: встраивается в сервер при сборке (VendorPublicKeyFile)");
        return 0;
    }

    private static int NewVendorPfx(string outputBase, string? password)
    {
        var pfxPath = outputBase + ".pfx";
        if (File.Exists(pfxPath))
            throw new InvalidOperationException(pfxPath + " уже существует — не перезаписываю ключ производителя");

        // Без --password — скрытый ввод дважды: пароль не остаётся в командной строке и истории оболочки
        if (string.IsNullOrEmpty(password))
            password = PasswordInput.Read("Пароль для PFX ключа производителя (не короче 12 символов): ", confirm: true);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=CodeGuard Vendor Key", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        // Срок сертификата для доверия не важен (сервер доверяет встроенному открытому ключу, а не сертификату)
        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(30));

        var directory = Path.GetDirectoryName(Path.GetFullPath(pfxPath));
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        File.WriteAllBytes(pfxPath, certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password));
        File.WriteAllText(outputBase + ".pub", key.ExportSubjectPublicKeyInfoPem());

        Console.WriteLine("Создан ключ производителя (ECDSA P-256) в PFX, отпечаток ключа " + Fingerprint(key));
        Console.WriteLine("  " + pfxPath + " — резервная копия под паролем: хранить вне рабочей машины (сейф, офлайн-носитель)");
        Console.WriteLine("  " + outputBase + ".pub — открытый ключ: встраивается в сервер при сборке (VendorPublicKeyFile)");
        Console.WriteLine("  Отпечаток сертификата: " + certificate.Thumbprint);
        Console.WriteLine("Для работы — импорт в хранилище неэкспортируемым и подпись по отпечатку:");
        Console.WriteLine("  Import-PfxCertificate -FilePath \"" + pfxPath + "\" -CertStoreLocation Cert:\\CurrentUser\\My -Password (Read-Host -AsSecureString)");
        Console.WriteLine("  CodeGuard.Pack sign-licenses --in licenses.json --key-thumbprint " + certificate.Thumbprint + " --server-keyid <KeyId>");
        return 0;
    }

    /// <summary>
    /// Подписывает licenses.json: показывает все условия и спрашивает подтверждение (assumeYes — без вопроса, для
    /// скриптов). До подтверждения файл не меняется. Рекомендуемый порядок: эталонный файл лицензий хранится у
    /// производителя, от заказчика берётся только KeyId сервера (--server-keyid), а не его копия файла.
    /// </summary>
    public static int SignLicenses(string licensesPath, string? keyPath, string? keyThumbprint, string? password,
        string? serverKeyId, string? version, string? fileExpires, bool bumpVersion, bool assumeYes)
    {
        if (!File.Exists(licensesPath))
            throw new FileNotFoundException("Файл лицензий не найден: " + licensesPath);

        // serverKeyId вписывается в сам файл — подпись покрывает и его, перенести файл на другой сервер нельзя
        var root = JsonNode.Parse(File.ReadAllText(licensesPath),
                       documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })
                   as JsonObject ?? throw new InvalidDataException("licenses.json должен быть JSON-объектом");
        var previousKeyId = root["serverKeyId"]?.GetValue<string>();
        if (!string.IsNullOrWhiteSpace(serverKeyId))
            root["serverKeyId"] = serverKeyId.Trim().ToUpperInvariant();

        var boundTo = root["serverKeyId"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(boundTo))
            throw new InvalidOperationException("В файле нет serverKeyId — укажите --server-keyid (KeyId сервера из activation.txt или keyid --cert server.cer)");
        if (root["licenses"] is not JsonArray { Count: > 0 } licenses)
            throw new InvalidOperationException("В файле нет лицензий");

        // Версия: защита от отката. --version задаёт явно; --bump увеличивает текущую на 1; иначе берётся из файла.
        var currentVersion = TryLong(root["version"]) ?? 0;
        long newVersion;
        if (!string.IsNullOrWhiteSpace(version))
            newVersion = long.Parse(version);
        else if (bumpVersion)
            newVersion = currentVersion + 1;
        else
            newVersion = currentVersion;
        if (newVersion < 0)
            throw new ArgumentException("Версия не может быть отрицательной");
        root["version"] = newVersion;

        // Срок действия самого файла (окно отката); пустая строка убирает поле
        if (fileExpires != null)
        {
            if (fileExpires.Length == 0)
                root.Remove("fileExpires");
            else
                root["fileExpires"] = DateOnly.ParseExact(fileExpires, "yyyy-MM-dd").ToString("yyyy-MM-dd");
        }

        var fileExpiresText = root["fileExpires"]?.GetValue<string>();

        // Ключ загружается до подтверждения: неверный пароль или отпечаток обнаружится сразу
        using var signer = VendorSigner.Open(keyPath, keyThumbprint, password);
        var key = signer.Key;

        // Проверка условий: подписывается ровно то, что показано
        Console.WriteLine("Файл:      " + Path.GetFullPath(licensesPath));
        Console.WriteLine("Сервер:    serverKeyId " + boundTo +
            (!string.IsNullOrWhiteSpace(previousKeyId) && !string.Equals(previousKeyId, boundTo, StringComparison.OrdinalIgnoreCase)
                ? "   (в файле был " + previousKeyId + " — будет заменён)" : string.Empty));
        Console.WriteLine("Версия:    " + newVersion + (newVersion != currentVersion ? "   (была " + currentVersion + "; сервер не примет версию ниже принятой)" : string.Empty));
        Console.WriteLine("Файл до:   " + (string.IsNullOrEmpty(fileExpiresText) ? "без срока (рекомендуется задать --file-expires)" : fileExpiresText));
        Console.WriteLine("Ключ:      производителя " + Fingerprint(key) + " (" + signer.Source + ")");
        Console.WriteLine("Лицензий:  " + licenses.Count);
        var number = 0;
        foreach (var license in licenses)
            Console.WriteLine("  " + ++number + ". " + DescribeLicense(license as JsonObject ?? throw new InvalidDataException("Лицензия №" + number + " — не JSON-объект")));
        Console.WriteLine();

        if (!assumeYes)
        {
            // Нет ответа (конец ввода, ввод не с консоли) — отказ: подписывать без подтверждения нельзя
            Console.Write("Подписать эти условия? (да/нет): ");
            var answer = (ReadAnswer() ?? string.Empty).Trim().ToLowerInvariant();
            if (answer is not ("да" or "д" or "yes" or "y"))
            {
                Console.WriteLine("Отменено — файл не изменён, подпись не создана.");
                return 3;
            }
        }

        var bytes = new UTF8Encoding(false).GetBytes(root.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }));
        File.WriteAllBytes(licensesPath, bytes);

        var signaturePath = Path.ChangeExtension(licensesPath, ".sig");
        File.WriteAllText(signaturePath, Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256)));

        Console.WriteLine("Подписано: " + licensesPath);
        Console.WriteLine("  подпись: " + signaturePath + " — положите оба файла в каталог сервера (служба подхватит на ходу)");
        return 0;
    }

    /// <summary>
    /// Ответ пользователя. С консоли — обычный ввод (Юникод); из перенаправленного ввода — как UTF-8
    /// (иначе .NET декодирует его в OEM-кодировке и кириллический «да» не распознаётся).
    /// </summary>
    private static string? ReadAnswer()
    {
        if (!Console.IsInputRedirected)
            return Console.ReadLine();

        using var reader = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
        return reader.ReadLine();
    }

    /// <summary>
    /// Проверяет подписанный файл так же, как сервер: подпись licenses.sig открытым ключом производителя и
    /// (если задан expectedServerKeyId) привязку к серверу. 0 — файл действителен, 1 — нет.
    /// </summary>
    public static int VerifyLicenses(string licensesPath, string publicKeyPath, string? expectedServerKeyId)
    {
        var signaturePath = Path.ChangeExtension(licensesPath, ".sig");
        if (!File.Exists(licensesPath))
            throw new FileNotFoundException("Файл лицензий не найден: " + licensesPath);
        if (!File.Exists(signaturePath))
        {
            Console.WriteLine("НЕ ПОДПИСАН: нет " + signaturePath);
            return 1;
        }

        using var key = ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(publicKeyPath));

        var bytes = File.ReadAllBytes(licensesPath);
        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(File.ReadAllText(signaturePath).Trim());
        }
        catch (FormatException)
        {
            Console.WriteLine("НЕДЕЙСТВИТЕЛЕН: подпись повреждена");
            return 1;
        }

        if (!key.VerifyData(bytes, signature, HashAlgorithmName.SHA256))
        {
            Console.WriteLine("НЕДЕЙСТВИТЕЛЕН: подпись не сходится (файл изменён или подписан другим ключом; ключ проверки " + Fingerprint(key) + ")");
            return 1;
        }

        var root = JsonNode.Parse(bytes) as JsonObject;
        var boundTo = root?["serverKeyId"]?.GetValue<string>() ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(expectedServerKeyId) &&
            !string.Equals(boundTo, expectedServerKeyId.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("НЕ ДЛЯ ЭТОГО СЕРВЕРА: serverKeyId " + boundTo + ", ожидался " + expectedServerKeyId.Trim().ToUpperInvariant());
            return 1;
        }

        var fileExpires = root?["fileExpires"]?.GetValue<string>();
        if (!string.IsNullOrWhiteSpace(fileExpires) && DateOnly.TryParseExact(fileExpires, "yyyy-MM-dd", out var fe)
            && DateOnly.FromDateTime(DateTime.UtcNow) > fe)
        {
            Console.WriteLine("СРОК ФАЙЛА ИСТЁК: fileExpires " + fileExpires + " (сервер отвергнет)");
            return 1;
        }

        Console.WriteLine("Подпись действительна (ключ производителя " + Fingerprint(key) + ")");
        Console.WriteLine("Сервер:    serverKeyId " + boundTo);
        Console.WriteLine("Версия:    " + (TryLong(root?["version"]) ?? 0));
        Console.WriteLine("Файл до:   " + (string.IsNullOrEmpty(fileExpires) ? "без срока" : fileExpires));
        var number = 0;
        foreach (var license in root?["licenses"] as JsonArray ?? new JsonArray())
            Console.WriteLine("  " + ++number + ". " + DescribeLicense(license as JsonObject ?? new JsonObject()));
        return 0;
    }

    /// <summary>Одна строка с условиями лицензии для проверки перед подписью.</summary>
    private static string DescribeLicense(JsonObject license)
    {
        string? Text(string name) => license[name] is JsonValue value && value.TryGetValue<string>(out var s) ? s : null;

        var keyId = Text("keyId");
        if (string.IsNullOrWhiteSpace(keyId))
            throw new InvalidDataException("В лицензии не указан keyId");

        var licensedTo = Text("licensedTo");
        var expires = Text("expires");
        var maxConnections = license["maxConnections"] is JsonValue m && m.TryGetValue<int>(out var n) ? n : 0;
        if (maxConnections < 0)
            throw new InvalidDataException("maxConnections не может быть отрицательным (KeyId " + keyId + ")");
        var products = license["products"] is JsonArray list && list.Count > 0
            ? string.Join(", ", list.Select(p => p?.ToString()))
            : "все";

        return "клиент " + keyId +
            " | кому: " + (string.IsNullOrWhiteSpace(licensedTo) ? "(не указано)" : licensedTo) +
            " | до: " + (string.IsNullOrWhiteSpace(expires) ? "бессрочно" : expires) +
            " | подключений: " + (maxConnections == 0 ? "без ограничения" : maxConnections.ToString()) +
            " | продукты: " + products;
    }

    private static long? TryLong(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<long>(out var n) ? n : null;

    private static string Fingerprint(ECDsa key) =>
        Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()), 0, 8);
}
