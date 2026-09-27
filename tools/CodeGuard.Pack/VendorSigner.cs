using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CodeGuard.Pack;

/// <summary>
/// Закрытый ключ производителя (ECDSA P-256) для подписи лицензий. Откуда берётся:
///   --key vendor.key            PEM (PKCS#8, возможно под паролем)
///   --key vendor.pfx            PFX с сертификатом ключа производителя (--password)
///   --key-thumbprint отпечаток   сертификат в хранилище CurrentUser\My или LocalMachine\My — ключ может быть
///                               неэкспортируемым (или на токене): файла с закрытым ключом на диске нет
/// </summary>
internal sealed class VendorSigner : IDisposable
{
    private readonly X509Certificate2? _certificate;

    private VendorSigner(ECDsa key, string source, X509Certificate2? certificate = null)
    {
        Key = key;
        Source = source;
        _certificate = certificate;
    }

    public ECDsa Key { get; }

    /// <summary>Откуда взят ключ — для вывода перед подписью.</summary>
    public string Source { get; }

    public static VendorSigner Open(string? keyPath, string? thumbprint, string? password)
    {
        if (!string.IsNullOrWhiteSpace(thumbprint))
        {
            if (!string.IsNullOrWhiteSpace(keyPath))
                throw new ArgumentException("Укажите что-то одно: --key или --key-thumbprint");
            return FromStore(thumbprint);
        }

        if (string.IsNullOrWhiteSpace(keyPath))
            throw new ArgumentException("Не указан ключ производителя: --key <vendor.key|vendor.pfx> или --key-thumbprint <отпечаток>");
        if (!File.Exists(keyPath))
            throw new FileNotFoundException("Ключ производителя не найден: " + keyPath);

        var extension = Path.GetExtension(keyPath).ToLowerInvariant();
        return extension is ".pfx" or ".p12" ? FromPfx(keyPath, password) : FromPem(keyPath, password);
    }

    private static VendorSigner FromStore(string thumbprint)
    {
        thumbprint = thumbprint.Replace(" ", string.Empty).Trim();
        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            using var store = new X509Store(StoreName.My, location);
            try
            {
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            }
            catch
            {
                continue;
            }

            foreach (var certificate in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false))
            {
                if (!certificate.HasPrivateKey)
                {
                    certificate.Dispose();
                    continue;
                }

                var key = certificate.GetECDsaPrivateKey()
                    ?? throw new InvalidOperationException("Сертификат " + thumbprint + " — не ECDSA: ключ производителя должен быть ECDSA P-256");
                return new VendorSigner(key, "хранилище " + location + "\\My, " + certificate.Subject, certificate);
            }
        }

        throw new InvalidOperationException("Сертификат с отпечатком " + thumbprint + " и закрытым ключом не найден в хранилище My");
    }

    private static VendorSigner FromPfx(string path, string? password)
    {
        password ??= PasswordInput.Read("Пароль PFX ключа производителя: ", confirm: false);
        var certificate = X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.EphemeralKeySet);
        var key = certificate.GetECDsaPrivateKey();
        if (key == null)
        {
            certificate.Dispose();
            throw new InvalidOperationException("В " + path + " нет закрытого ключа ECDSA");
        }

        return new VendorSigner(key, "PFX " + Path.GetFileName(path), certificate);
    }

    private static VendorSigner FromPem(string path, string? password)
    {
        var key = ECDsa.Create();
        var pem = File.ReadAllText(path);
        if (pem.Contains("ENCRYPTED PRIVATE KEY", StringComparison.Ordinal))
        {
            if (string.IsNullOrEmpty(password))
                password = PasswordInput.Read("Пароль ключа производителя: ", confirm: false);
            key.ImportFromEncryptedPem(pem, password);
        }
        else
        {
            key.ImportFromPem(pem);
        }

        return new VendorSigner(key, "PEM " + Path.GetFileName(path));
    }

    public void Dispose()
    {
        Key.Dispose();
        _certificate?.Dispose();
    }
}
