using System.Security.Cryptography;

namespace CodeGuard.LicenseServer.Licensing;

/// <summary>
/// Открытый ключ производителя (ECDSA P-256), которым проверяется подпись файла лицензий.
/// Встроен в exe как ресурс vendor.pub (см. VendorPublicKeyFile в .csproj): подменить его можно только
/// пересборкой сервера. Закрытая часть (vendor.key) у производителя, на сервер не попадает.
/// </summary>
public static class VendorKey
{
    public static ECDsa Load()
    {
        using var stream = typeof(VendorKey).Assembly.GetManifestResourceStream("vendor.pub")
            ?? throw new InvalidOperationException("В сервер не встроен открытый ключ производителя (vendor.pub)");
        using var reader = new StreamReader(stream);

        var key = ECDsa.Create();
        key.ImportFromPem(reader.ReadToEnd());
        return key;
    }

    /// <summary>Короткий отпечаток ключа для журнала (первые 8 байт SHA-256 SubjectPublicKeyInfo).</summary>
    public static string Fingerprint(ECDsa key) =>
        Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()), 0, 8);
}
