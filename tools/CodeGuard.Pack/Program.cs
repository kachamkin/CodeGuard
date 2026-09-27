using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CodeGuard.Protection;

namespace CodeGuard.Pack;

/// <summary>
/// Упаковщик продуктов для сервера лицензий CodeGuard.
///
///   pack    --in &lt;файл&gt; --out &lt;продукт.cgp&gt; --server-cert &lt;server.cer&gt; [--name &lt;имя файла&gt;]
///   info    --in &lt;продукт.cgp&gt;
///   newcert --out &lt;база имени&gt; --password &lt;пароль&gt; [--subject "CN=..."] [--usage client|server] [--years 5]
///
/// Файл шифруется на сертификат сервера лицензий; сервер расшифровывает его своим закрытым ключом и отдаёт
/// содержимое клиенту по взаимному TLS. Условия лицензий (срок, подключения, продукты) — в licenses.json сервера.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        try
        {
            if (args.Length == 0)
                return Usage();

            var options = ParseOptions(args.AsSpan(1));
            return args[0].ToLowerInvariant() switch
            {
                "pack" => Pack(options),
                "info" => Info(options),
                "newcert" => NewCert(options),
                "newvendorkey" => VendorLicensing.NewVendorKey(options.Require("out"), options.Get("password"), options.Get("format")),
                "sign-licenses" => VendorLicensing.SignLicenses(options.Require("in"), options.Get("key"), options.Get("key-thumbprint"),
                    options.Get("password"), options.Get("server-keyid"), options.Get("version"), options.Get("file-expires"),
                    options.Get("bump") is "1" or "true" or "yes", options.Get("yes") is "1" or "true" or "yes"),
                "verify-licenses" => VendorLicensing.VerifyLicenses(options.Require("in"), options.Require("pub"), options.Get("server-keyid")),
                "keyid" => KeyId(options),
                _ => Usage(),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Ошибка: " + ex.Message);
            return 1;
        }
    }

    private static int Pack(Options options)
    {
        var input = options.Require("in");
        var output = options.Require("out");
        var fileName = options.Get("name") ?? Path.GetFileName(input);

        using var serverCertificate = LoadCertificate(options.Require("server-cert"), options.Get("pfx-password"));

        var content = File.ReadAllBytes(input);
        var payload = PayloadFormat.Encrypt(content, fileName, serverCertificate);

        var directory = Path.GetDirectoryName(Path.GetFullPath(output));
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        File.WriteAllBytes(output, payload);

        Console.WriteLine($"Упаковано: {input} ({content.Length} байт) -> {output} ({payload.Length} байт)");
        Console.WriteLine($"Имя файла: {fileName}");
        Console.WriteLine($"Сертификат сервера: {serverCertificate.Subject}  KeyId={PayloadFormat.KeyIdToString(PayloadFormat.KeyIdOf(serverCertificate))}");
        Console.WriteLine($"Продукт для licenses.json: \"{Path.GetFileNameWithoutExtension(output)}\"");
        return 0;
    }

    private static int Info(Options options)
    {
        var payload = File.ReadAllBytes(options.Require("in"));
        var header = PayloadFormat.ReadHeader(payload);
        Console.WriteLine($"Файл: {header.FileName}");
        Console.WriteLine($"Размер: {payload.Length} байт");
        Console.WriteLine($"Сертификат сервера: KeyId={PayloadFormat.KeyIdToString(header.KeyId)}");
        return 0;
    }

    /// <summary>
    /// Самоподписанный RSA-сертификат: &lt;out&gt;.pfx (с закрытым ключом) и &lt;out&gt;.cer (открытая часть).
    /// usage=client — клиентская аутентификация (выдаётся лицензиату), usage=server — сертификат сервера лицензий.
    /// </summary>
    private static int NewCert(Options options)
    {
        var output = options.Require("out");
        var password = options.Require("password");
        var usage = (options.Get("usage") ?? "client").ToLowerInvariant();
        if (usage is not ("client" or "server"))
            throw new ArgumentException("--usage: client или server");

        var server = usage == "server";
        var subject = options.Get("subject") ?? (server ? "CN=CodeGuard License Server" : "CN=CodeGuard User");
        var years = int.Parse(options.Get("years") ?? "5");

        using var rsa = RSA.Create(3072);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature, critical: false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new Oid(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2"), // serverAuth | clientAuth
        }, critical: false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));

        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(years));

        var directory = Path.GetDirectoryName(Path.GetFullPath(output));
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        File.WriteAllBytes(output + ".pfx", certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password));
        File.WriteAllBytes(output + ".cer", certificate.Export(X509ContentType.Cert));

        Console.WriteLine($"Создан сертификат {subject} ({usage}), действует до {certificate.NotAfter:dd.MM.yyyy}");
        if (server)
        {
            Console.WriteLine($"  {output}.pfx — для сервера лицензий (--cert)");
            Console.WriteLine($"  {output}.cer — для упаковщика (pack --server-cert) и клиентов (СертификатСервера)");
        }
        else
        {
            Console.WriteLine($"  {output}.pfx — лицензиату (Извлечь: Pfx + Пароль)");
            Console.WriteLine($"  {output}.cer — открытая часть");
        }

        Console.WriteLine($"  KeyId={PayloadFormat.KeyIdToString(PayloadFormat.KeyIdOf(certificate))}");
        Console.WriteLine($"  Отпечаток={certificate.Thumbprint}");
        return 0;
    }

    /// <summary>
    /// KeyId сертификата (SHA-256 SubjectPublicKeyInfo, hex) — для сверки KeyId сервера из activation.txt с
    /// полученным от заказчика server.cer, а также KeyId клиента для licenses.json.
    /// </summary>
    private static int KeyId(Options options)
    {
        using var certificate = LoadCertificate(options.Require("cert"), options.Get("pfx-password"));
        Console.WriteLine("KeyId:      " + PayloadFormat.KeyIdToString(PayloadFormat.KeyIdOf(certificate)));
        Console.WriteLine("Отпечаток:  " + certificate.Thumbprint);
        Console.WriteLine("Субъект:    " + certificate.Subject);
        Console.WriteLine("Действует:  " + certificate.NotBefore.ToString("dd.MM.yyyy") + " — " + certificate.NotAfter.ToString("dd.MM.yyyy"));
        return 0;
    }

    private static X509Certificate2 LoadCertificate(string path, string? pfxPassword)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException("Сертификат не найден: " + path);

        var extension = Path.GetExtension(path).ToLowerInvariant();
        if (extension is ".pfx" or ".p12")
            return X509CertificateLoader.LoadPkcs12FromFile(path, pfxPassword ?? string.Empty, X509KeyStorageFlags.EphemeralKeySet);

        var bytes = File.ReadAllBytes(path);
        if (bytes.AsSpan().StartsWith("-----BEGIN"u8))
            return X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(bytes));

        return X509CertificateLoader.LoadCertificate(bytes);
    }

    private static int Usage()
    {
        Console.WriteLine("""
            CodeGuard.Pack — упаковщик продуктов для сервера лицензий CodeGuard

              pack    --in <файл> --out <продукт.cgp> --server-cert <server.cer> [--name <имя файла>]
                      Имя продукта — имя выходного файла без .cgp (его запрашивает клиент).
              info    --in <продукт.cgp>
              newcert --out <база имени> --password <пароль> [--subject "CN=..."]
                      [--usage client|server] [--years 5]

            Подпись лицензий (ключ производителя; сервер принимает только подписанный licenses.json):
              newvendorkey  --out <база имени> [--password <пароль>] [--format pem|pfx]
                            pem: <база>.key — закрытый ключ PKCS#8; pfx: <база>.pfx — сертификат ключа под паролем
                            (импортировать в хранилище неэкспортируемым, подписывать по отпечатку);
                            <база>.pub — открытый ключ, встраивается в сервер
              sign-licenses --in licenses.json (--key vendor.key|vendor.pfx [--password <п>] | --key-thumbprint <отпечаток>)
                            [--server-keyid <hex>] [--version N | --bump 1] [--file-expires ГГГГ-ММ-ДД] [--yes 1]
                            показывает условия (в т. ч. версию и срок файла) и после подтверждения пишет licenses.sig;
                            версия защищает от отката (сервер не примет ниже принятой), --bump увеличивает на 1;
                            --file-expires ограничивает окно отката. Подписывайте свой эталонный файл, а не присланный.
              verify-licenses --in licenses.json --pub vendor.pub [--server-keyid <hex>]
                            проверка подписанного файла так же, как на сервере (перед отправкой заказчику)
              keyid         --cert <server.cer|client.cer> — KeyId сертификата (сверка с activation.txt)
            """);
        return 2;
    }

    private static Options ParseOptions(ReadOnlySpan<string> args)
    {
        var options = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal) || i + 1 >= args.Length)
                throw new ArgumentException("Неверный параметр: " + args[i]);

            options.Add(args[i][2..].ToLowerInvariant(), args[++i]);
        }

        return options;
    }

    private sealed class Options
    {
        private readonly List<(string Key, string Value)> _items = new();

        public void Add(string key, string value) => _items.Add((key, value));

        public string? Get(string key) => _items.LastOrDefault(item => item.Key == key).Value;

        public string Require(string key) => Get(key) ?? throw new ArgumentException("Не указан обязательный параметр --" + key);
    }
}
