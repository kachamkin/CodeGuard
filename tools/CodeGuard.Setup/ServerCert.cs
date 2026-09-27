using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CodeGuard.Setup;

/// <summary>
/// Ключ сервера лицензий в TPM этого компьютера (Microsoft Platform Crypto Provider): создаётся внутри чипа,
/// не экспортируется и не переносится на другую машину. На нём — TLS-сертификат сервера (LocalMachine\My)
/// и расшифровка продуктов. Повторная установка на той же машине использует тот же ключ.
/// </summary>
internal static class ServerCert
{
    public const string DefaultKeyName = "CodeGuard License Server";
    private static readonly CngProvider Tpm = new("Microsoft Platform Crypto Provider");

    /// <summary>Доступен ли TPM (провайдер открывается и умеет создавать ключи). null — да, иначе причина.</summary>
    public static string? TpmUnavailableReason()
    {
        try
        {
            CngKey.Exists(DefaultKeyName, Tpm, CngKeyOpenOptions.MachineKey);
            return null;
        }
        catch (Exception ex)
        {
            return "TPM недоступен (" + ex.Message + ")";
        }
    }

    /// <summary>
    /// Сертификат сервера на ключе TPM: существующий (ключ и сертификат уже есть) или новый.
    /// Возвращает открытую часть сертификата (установленная копия — в LocalMachine\My).
    /// </summary>
    public static X509Certificate2 EnsureInTpm(string keyName, string subject, int years, out bool created)
    {
        using var key = OpenOrCreateKey(keyName, out var keyCreated);
        using var rsa = new RSACng(key);
        var spki = rsa.ExportSubjectPublicKeyInfo();

        using (var store = new X509Store(StoreName.My, StoreLocation.LocalMachine))
        {
            store.Open(OpenFlags.ReadWrite);
            if (!keyCreated)
            {
                foreach (var existing in store.Certificates)
                {
                    if (existing.HasPrivateKey && existing.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))
                    {
                        created = false;
                        return X509CertificateLoader.LoadCertificate(existing.RawData);
                    }
                }
            }

            var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature, critical: false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));

            var now = DateTimeOffset.UtcNow;
            // Сертификат ссылается на именованный ключ TPM — в хранилище сохраняется эта связь, а не сам ключ
            using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(years));
            store.Add(certificate);
            created = true;
            return X509CertificateLoader.LoadCertificate(certificate.RawData);
        }
    }

    private static CngKey OpenOrCreateKey(string keyName, out bool created)
    {
        if (CngKey.Exists(keyName, Tpm, CngKeyOpenOptions.MachineKey))
        {
            created = false;
            return CngKey.Open(keyName, Tpm, CngKeyOpenOptions.MachineKey);
        }

        var parameters = new CngKeyCreationParameters
        {
            Provider = Tpm,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None, // ключ не покидает TPM
            KeyUsage = CngKeyUsages.AllUsages,
        };
        // TPM 2.0 поддерживает RSA-2048 (3072 большинство чипов не умеет)
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));

        created = true;
        return CngKey.Create(CngAlgorithm.Rsa, keyName, parameters);
    }

    /// <summary>Выдаёт учётной записи доступ к ключу сервера в TPM (для службы не под LocalSystem).</summary>
    public static void GrantKeyAccess(string keyName, System.Security.Principal.SecurityIdentifier account)
    {
        using var key = CngKey.Open(keyName, Tpm, CngKeyOpenOptions.MachineKey);
        TpmKeyAccess.Grant(key, account);
    }

    /// <summary>
    /// Удаляет сертификат сервера из LocalMachine\My и ключ из TPM. Возвращает KeyId удалённого ключа (hex)
    /// или null, если ключа не было — по нему вызывающий убирает и файл состояния сервера.
    /// </summary>
    public static string? RemoveFromTpm(string keyName)
    {
        if (!CngKey.Exists(keyName, Tpm, CngKeyOpenOptions.MachineKey))
            return null;

        string keyId;
        using var key = CngKey.Open(keyName, Tpm, CngKeyOpenOptions.MachineKey);
        using (var rsa = new RSACng(key))
        {
            var spki = rsa.ExportSubjectPublicKeyInfo();
            keyId = Convert.ToHexString(SHA256.HashData(spki));
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            foreach (var certificate in store.Certificates)
            {
                if (certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))
                    store.Remove(certificate);
            }
        }

        key.Delete();
        return keyId;
    }
}
