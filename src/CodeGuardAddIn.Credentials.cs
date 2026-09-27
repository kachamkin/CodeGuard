using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CodeGuard.Native;

namespace CodeGuard;

public sealed partial class CodeGuardAddIn
{
    private const int MaxPasswordAttempts = 3;

    /// <summary>Сертификат сервера (.cer DER или PEM): ДвоичныеДанные, путь к файлу или Base64.</summary>
    private static X509Certificate2 ReadServerCertificate(in TVariant arg)
    {
        var (bytes, _) = ReadBinary(arg, "СертификатСервера");
        try
        {
            return bytes.AsSpan().StartsWith("-----BEGIN"u8)
                ? X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(bytes))
                : X509CertificateLoader.LoadCertificate(bytes);
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("СертификатСервера не является сертификатом X.509 (" + ex.Message + ")", ex);
        }
    }

    /// <summary>
    /// Клиентский сертификат: отпечаток установленного (параметр или свойство ОтпечатокСертификата) либо PFX.
    /// PFX с паролем ставится в My и дальше доступен по отпечатку; без пароля — пароль спрашивается диалогом,
    /// в хранилище ничего не ставится. null — пользователь отменил ввод пароля.
    /// </summary>
    private X509Certificate2? ResolveClientCertificate(in TVariant arg, string password)
    {
        X509Certificate2? certificate;
        if (arg.Type != VarType.Blob)
        {
            var text = Platform.GetString(arg).Trim();
            if (text.Length == 0)
                text = _thumbprint;
            if (text.Length == 0)
                throw new ArgumentException("Не передан Ключ: ожидается PFX (ДвоичныеДанные, путь, Base64) или отпечаток сертификата");

            if (!File.Exists(text) && CertificateStore.LooksLikeThumbprint(text))
            {
                certificate = CertificateStore.FindByThumbprint(text)
                    ?? throw new CryptographicException("Сертификат с отпечатком " + text + " и закрытым ключом не найден в хранилище My");
                _thumbprint = certificate.Thumbprint;
                return certificate;
            }
        }

        var (pfx, label) = ReadBinary(arg, "Ключ");
        certificate = password.Length > 0
            ? CertificateStore.LoadOrInstall(pfx, password)
            : LoadPfxInteractive(pfx, label);

        if (certificate != null)
            _thumbprint = certificate.Thumbprint;
        return certificate;
    }

    /// <summary>Запрашивает пароль диалогом; null — пользователь отказался.</summary>
    private static X509Certificate2? LoadPfxInteractive(byte[] pfx, string label)
    {
        var body = "Введите пароль лицензионного ключа";
        var detail = string.IsNullOrEmpty(label) ? null : "Файл ключа: " + label;

        for (var attempt = 1; ; attempt++)
        {
            var error = attempt == 1
                ? null
                : "Неверный пароль. Осталось попыток: " + (MaxPasswordAttempts - attempt + 1) + ".";
            var result = PasswordPrompt.Show("CodeGuard", "Проверка лицензии", body, detail, error, out var password);
            try
            {
                switch (result)
                {
                    case PromptResult.Cancelled:
                        return null;
                    case PromptResult.Unavailable:
                        throw new InvalidOperationException("Запросить пароль у пользователя нельзя (нет интерактивного сеанса) — передайте его параметром Пароль");
                }

                try
                {
                    return CertificateStore.LoadTemporary(pfx, password);
                }
                catch (CryptographicException) when (attempt < MaxPasswordAttempts)
                {
                    // Неверный пароль — покажем диалог снова с подсказкой
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan()));
            }
        }
    }

    private static void CheckValidity(X509Certificate2 certificate)
    {
        var now = DateTime.Now;
        if (now < certificate.NotBefore)
            throw new CryptographicException("Сертификат «" + certificate.Subject + "» ещё не действует (с " + certificate.NotBefore.ToString("dd.MM.yyyy") + ")");
        if (now > certificate.NotAfter)
            throw new CryptographicException("Срок действия сертификата «" + certificate.Subject + "» истёк " + certificate.NotAfter.ToString("dd.MM.yyyy"));
    }

    /// <summary>Двоичный параметр: ДвоичныеДанные, путь к файлу или Base64. Label — имя файла (пусто, если не файл).</summary>
    private static (byte[] Data, string Label) ReadBinary(in TVariant arg, string name)
    {
        if (arg.Type == VarType.Blob)
        {
            var bytes = Platform.GetBlob(arg);
            if (bytes.Length == 0)
                throw new ArgumentException(name + ": переданы пустые двоичные данные");
            return (bytes, string.Empty);
        }

        var text = Platform.GetString(arg).Trim();
        if (text.Length == 0)
            throw new ArgumentException("Не передан параметр " + name + ": ожидаются ДвоичныеДанные, путь к файлу или строка Base64");

        if (File.Exists(text))
            return (File.ReadAllBytes(text), Path.GetFileName(text));

        if (text.StartsWith("-----BEGIN", StringComparison.Ordinal))
            return (Encoding.ASCII.GetBytes(text), string.Empty);

        try
        {
            return (Convert.FromBase64String(text), string.Empty);
        }
        catch (FormatException)
        {
            throw new ArgumentException("Параметр " + name + " не является ни путём к существующему файлу, ни строкой Base64");
        }
    }

    /// <summary>Текст ошибки с учётом вложенных исключений.</summary>
    private static string Describe(Exception ex)
    {
        var root = ex.GetBaseException();
        return ReferenceEquals(root, ex) || string.IsNullOrEmpty(root.Message) || ex.Message.Contains(root.Message)
            ? ex.Message
            : ex.Message + " → " + root.Message;
    }
}
