using System.Security.Cryptography.X509Certificates;

namespace CodeGuard.LicenseServer.Licensing;

/// <summary>Сертификат сервера (RSA, с закрытым ключом): для TLS и для расшифровки продуктов.</summary>
public static class ServerCertificate
{
    /// <summary>Из PFX. Флаги по умолчанию: SChannel не работает с эфемерным ключом.</summary>
    public static X509Certificate2 FromPfx(string path, string password)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException("PFX сервера не найден: " + path);

        return Validate(X509CertificateLoader.LoadPkcs12FromFile(path, password));
    }

    /// <summary>Из хранилища My: сначала компьютера, затем пользователя.</summary>
    public static X509Certificate2 FromStore(string thumbprint)
    {
        thumbprint = thumbprint.Replace(" ", string.Empty).Trim();
        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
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

            var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
            if (found.Count > 0)
                return Validate(found[0]);
        }

        throw new InvalidOperationException("Сертификат с отпечатком " + thumbprint + " не найден в хранилище My");
    }

    private static X509Certificate2 Validate(X509Certificate2 certificate)
    {
        if (!certificate.HasPrivateKey)
            throw new InvalidOperationException("У сертификата сервера нет закрытого ключа");
        if (certificate.GetRSAPublicKey() == null)
            throw new InvalidOperationException("Сертификат сервера должен быть RSA");
        return certificate;
    }
}
