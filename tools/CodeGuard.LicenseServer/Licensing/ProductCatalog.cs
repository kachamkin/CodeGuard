using System.Security.Cryptography.X509Certificates;
using CodeGuard.Protection;

namespace CodeGuard.LicenseServer.Licensing;

/// <summary>Расшифрованный продукт: имя файла для клиента и содержимое.</summary>
public sealed record ProductContent(string FileName, byte[] Content);

/// <summary>
/// Каталог продуктов: файлы вида имя.cgp в каталоге products, упакованные на сертификат сервера.
/// Расшифровка — в памяти, при каждой выдаче.
/// </summary>
public sealed class ProductCatalog(string directory, X509Certificate2 serverCertificate)
{
    public const string Extension = ".cgp";

    public string Directory => directory;

    /// <summary>Имя продукта: буквы, цифры, точка, дефис, подчёркивание (без путей).</summary>
    public static bool IsValidName(string product) =>
        product.Length is > 0 and <= 128
        && product.All(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_')
        && product.Trim('.').Length > 0;

    /// <summary>null — такого продукта нет.</summary>
    public ProductContent? Open(string product)
    {
        if (!IsValidName(product))
            return null;

        var path = Path.Combine(directory, product + Extension);
        if (!File.Exists(path))
            return null;

        var payload = File.ReadAllBytes(path);
        var content = PayloadFormat.Decrypt(payload, serverCertificate, out var header);
        return new ProductContent(header.FileName, content);
    }

    public int Count =>
        System.IO.Directory.Exists(directory) ? System.IO.Directory.GetFiles(directory, "*" + Extension).Length : 0;
}
