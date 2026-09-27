using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CodeGuard;

/// <summary>
/// Клиентский сертификат для взаимного TLS. SChannel не принимает эфемерные ключи, поэтому ключ либо
/// берётся из хранилища My, либо загружается во временный контейнер (удаляется при Dispose).
/// </summary>
internal static class CertificateStore
{
    /// <summary>Строка похожа на отпечаток SHA-1 (40 hex, пробелы допускаются).</summary>
    public static bool LooksLikeThumbprint(string text)
    {
        var compact = text.Replace(" ", string.Empty);
        return compact.Length == 40 && compact.All(Uri.IsHexDigit);
    }

    /// <summary>Сертификат с закрытым ключом из My (пользователя, затем компьютера); null — не найден.</summary>
    public static X509Certificate2? FindByThumbprint(string thumbprint)
    {
        thumbprint = thumbprint.Replace(" ", string.Empty);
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
                if (certificate.HasPrivateKey)
                    return certificate;
                certificate.Dispose();
            }
        }

        return null;
    }

    /// <summary>
    /// Ставит PFX в My текущего пользователя (неэкспортируемый, без усиленной защиты) или берёт уже
    /// установленный. Если записать в хранилище нельзя — временная загрузка. Неверный пароль — исключение.
    /// </summary>
    public static X509Certificate2 LoadOrInstall(byte[] pfx, ReadOnlySpan<char> password)
    {
        var temporary = LoadTemporary(pfx, password);

        var installed = FindByThumbprint(temporary.Thumbprint);
        if (installed != null)
        {
            temporary.Dispose();
            return installed;
        }

        try
        {
            var persisted = X509CertificateLoader.LoadPkcs12(pfx, password,
                X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.UserKeySet);

            using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
            {
                store.Open(OpenFlags.ReadWrite);
                store.Add(persisted);
            }

            temporary.Dispose();
            return persisted;
        }
        catch
        {
            return temporary;
        }
    }

    /// <summary>Загрузка без установки: ключ во временном контейнере пользователя, удаляется при Dispose.</summary>
    public static X509Certificate2 LoadTemporary(byte[] pfx, ReadOnlySpan<char> password)
    {
        X509Certificate2Collection collection;
        try
        {
            collection = X509CertificateLoader.LoadPkcs12Collection(pfx, password, X509KeyStorageFlags.UserKeySet);
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("Не удалось открыть PFX: неверный пароль или повреждённый контейнер (" + ex.Message + ")", ex);
        }

        X509Certificate2? chosen = null;
        foreach (var certificate in collection)
        {
            if (chosen == null && certificate.HasPrivateKey)
                chosen = certificate;
            else
                certificate.Dispose();
        }

        return chosen ?? throw new CryptographicException("В PFX нет сертификата с закрытым ключом");
    }
}
