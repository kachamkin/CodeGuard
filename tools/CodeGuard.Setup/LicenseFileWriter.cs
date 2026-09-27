using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CodeGuard.Protection;

namespace CodeGuard.Setup;

/// <summary>Одна лицензия для licenses.json сервера.</summary>
internal sealed class LicenseEntry
{
    [JsonPropertyName("keyId")] public string KeyId { get; set; } = string.Empty;
    [JsonPropertyName("licensedTo")] public string LicensedTo { get; set; } = string.Empty;
    [JsonPropertyName("expires")] public string? Expires { get; set; }
    [JsonPropertyName("maxConnections")] public int MaxConnections { get; set; }
    [JsonPropertyName("products")] public List<string>? Products { get; set; }
}

internal sealed class LicenseFileModel
{
    [JsonPropertyName("serverKeyId")] public string? ServerKeyId { get; set; }
    [JsonPropertyName("version")] public long Version { get; set; }
    [JsonPropertyName("licenses")] public List<LicenseEntry> Licenses { get; set; } = new();
}

[JsonSourceGenerationOptions(WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(LicenseFileModel))]
internal sealed partial class LicenseJsonContext : JsonSerializerContext;

/// <summary>Пишет licenses.json с одной первой лицензией по клиентскому сертификату (.cer).</summary>
internal static class LicenseFileWriter
{
    /// <summary>KeyId клиента (SHA-256 SubjectPublicKeyInfo) из .cer/.pem, hex.</summary>
    public static string ClientKeyId(string clientCerPath)
    {
        if (!File.Exists(clientCerPath))
            throw new FileNotFoundException("Клиентский сертификат не найден: " + clientCerPath);

        var bytes = File.ReadAllBytes(clientCerPath);
        using var certificate = bytes.AsSpan().StartsWith("-----BEGIN"u8)
            ? X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(bytes))
            : X509CertificateLoader.LoadCertificate(bytes);
        return Convert.ToHexString(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    /// <summary>
    /// Пишет черновик licenses.json с одной лицензией, выпущенный для serverKeyId этого сервера.
    /// product — единственный разрешённый продукт (пусто — все). expires — «ГГГГ-ММ-ДД» или пусто (бессрочно).
    /// Сервер примет файл только после подписи производителя (CodeGuard.Pack sign-licenses → licenses.sig).
    /// </summary>
    public static void WriteInitial(string path, string serverKeyId, string keyId, string licensedTo, string? expires,
        int maxConnections, string? product)
    {
        var model = new LicenseFileModel
        {
            ServerKeyId = serverKeyId,
            Version = 1,
            Licenses =
            {
                new LicenseEntry
                {
                    KeyId = keyId,
                    LicensedTo = licensedTo,
                    Expires = string.IsNullOrWhiteSpace(expires) ? null : expires,
                    MaxConnections = maxConnections,
                    Products = string.IsNullOrWhiteSpace(product) ? null : new List<string> { product },
                },
            },
        };

        var json = JsonSerializer.Serialize(model, LicenseJsonContext.Default.LicenseFileModel);
        File.WriteAllText(path, json, new UTF8Encoding(false));
    }

    /// <summary>
    /// Уже лежит подписанный файл для этого сервера (licenses.sig есть, serverKeyId совпадает)?
    /// Саму подпись проверяет служба; здесь — только чтобы не затереть его при переустановке.
    /// </summary>
    public static bool IsSignedFor(string path, string serverKeyId)
    {
        try
        {
            if (!File.Exists(path) || !File.Exists(Path.ChangeExtension(path, ".sig")))
                return false;
            var model = JsonSerializer.Deserialize(File.ReadAllBytes(path), LicenseJsonContext.Default.LicenseFileModel);
            return string.Equals(model?.ServerKeyId?.Trim(), serverKeyId, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Памятка по активации: KeyId сервера и команда подписи для производителя.</summary>
    public static void WriteActivation(string path, string serverKeyId, string thumbprint, string licensesPath)
    {
        var nl = Environment.NewLine;
        var text =
            "Активация сервера лицензий CodeGuard" + nl + nl +
            "KeyId сервера:  " + serverKeyId + nl +
            "Сертификат:     " + thumbprint + " (LocalMachine\\My, ключ в TPM)" + nl + nl +
            "Сервер выдаёт продукты только по файлу лицензий, подписанному производителем для этого KeyId." + nl +
            "Передайте производителю KeyId сервера и server.cer (для сверки: CodeGuard.Pack keyid --cert server.cer)." + nl + nl +
            "Производитель подписывает СВОЙ эталонный файл лицензий для этого сервера (черновик licenses.json отсюда —" + nl +
            "только подсказка: его могли изменить до отправки), проверяя показанные условия:" + nl + nl +
            "  CodeGuard.Pack sign-licenses --in <эталонный licenses.json> --key-thumbprint <отпечаток ключа производителя> --server-keyid " + serverKeyId + nl +
            "  (или --key vendor.key / vendor.pfx --password <пароль>; проверка — verify-licenses --pub vendor.pub)" + nl + nl +
            "и возвращает licenses.json + licenses.sig — положите их сюда:" + nl +
            "  " + Path.GetDirectoryName(licensesPath) + nl +
            "Служба подхватит их на ходу (за 2 с)." + nl;
        File.WriteAllText(path, text, new UTF8Encoding(true));
    }
}
