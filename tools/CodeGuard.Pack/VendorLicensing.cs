using System.Security.Cryptography;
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
    public static int NewVendorKey(string outputBase, string? password)
    {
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

    /// <summary>
    /// Подписывает licenses.json: показывает все условия и спрашивает подтверждение (assumeYes — без вопроса, для
    /// скриптов). До подтверждения файл не меняется. Рекомендуемый порядок: эталонный файл лицензий хранится у
    /// производителя, от заказчика берётся только KeyId сервера (--server-keyid), а не его копия файла.
    /// </summary>
    public static int SignLicenses(string licensesPath, string keyPath, string? password, string? serverKeyId, bool assumeYes)
    {
        if (!File.Exists(licensesPath))
            throw new FileNotFoundException("Файл лицензий не найден: " + licensesPath);
        if (!File.Exists(keyPath))
            throw new FileNotFoundException("Ключ производителя не найден: " + keyPath);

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

        // Ключ загружается до подтверждения: неверный пароль обнаружится сразу
        using var key = LoadVendorKey(keyPath, password);

        // Проверка условий: подписывается ровно то, что показано
        Console.WriteLine("Файл:      " + Path.GetFullPath(licensesPath));
        Console.WriteLine("Сервер:    serverKeyId " + boundTo +
            (!string.IsNullOrWhiteSpace(previousKeyId) && !string.Equals(previousKeyId, boundTo, StringComparison.OrdinalIgnoreCase)
                ? "   (в файле был " + previousKeyId + " — будет заменён)" : string.Empty));
        Console.WriteLine("Ключ:      производителя " + Fingerprint(key));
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

    private static ECDsa LoadVendorKey(string keyPath, string? password)
    {
        var key = ECDsa.Create();
        var pem = File.ReadAllText(keyPath);
        if (pem.Contains("ENCRYPTED PRIVATE KEY", StringComparison.Ordinal))
        {
            if (string.IsNullOrEmpty(password))
                throw new InvalidOperationException("Ключ производителя под паролем — укажите --password");
            key.ImportFromEncryptedPem(pem, password);
        }
        else
        {
            key.ImportFromPem(pem);
        }

        return key;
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

    private static string Fingerprint(ECDsa key) =>
        Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()), 0, 8);
}
