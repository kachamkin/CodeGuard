using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace CodeGuard.Protection;

/// <summary>Заголовок защищённого файла продукта: исходное имя файла и KeyId сертификата сервера.</summary>
public sealed record PayloadHeader(string FileName, byte[] KeyId);

/// <summary>
/// Формат защищённого файла продукта (.cgp), который хранится на сервере лицензий. Общий для упаковщика
/// (шифрование на сертификат сервера) и сервера (расшифровка его закрытым ключом).
///
///   "CGRD" | u8 версия = 4 | u16 длина | имя файла UTF-8
///   | 32 байта KeyId сертификата сервера | u16 длина | ключ содержимого, RSA-OAEP-SHA256
///   | 12 байт nonce | 16 байт тег | шифртекст AES-256-GCM
///
/// Заголовок (всё до nonce) входит в AAD: подменить имя файла нельзя, тег GCM не сойдётся.
/// Расшифровать может только владелец закрытого ключа сертификата сервера.
/// </summary>
public static class PayloadFormat
{
    public const byte Version = 4;
    public const int KeyIdLength = 32;
    public const int KeyLength = 32;
    public const int NonceLength = 12;
    public const int TagLength = 16;

    private static ReadOnlySpan<byte> Magic => "CGRD"u8;

    /// <summary>Идентификатор ключа сертификата (SHA-256 SubjectPublicKeyInfo): не зависит от перевыпуска с тем же ключом.</summary>
    public static byte[] KeyIdOf(X509Certificate2 certificate) =>
        SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo());

    public static string KeyIdToString(ReadOnlySpan<byte> keyId) => Convert.ToHexString(keyId);

    // ------------------------------------------------------------------ упаковка

    /// <summary>Шифрует содержимое на сертификат сервера (нужен только открытый ключ RSA).</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, string fileName, X509Certificate2 serverCertificate)
    {
        var nameBytes = Encoding.UTF8.GetBytes(fileName);
        if (nameBytes.Length == 0 || nameBytes.Length > ushort.MaxValue)
            throw new ArgumentException("Недопустимое имя файла");

        using var rsa = serverCertificate.GetRSAPublicKey()
            ?? throw new ArgumentException("Сертификат «" + serverCertificate.Subject + "»: поддерживаются только RSA-ключи");

        var key = new byte[KeyLength];
        try
        {
            RandomNumberGenerator.Fill(key);
            var wrapped = rsa.Encrypt(key, RSAEncryptionPadding.OaepSHA256);

            var header = new MemoryStream();
            header.Write(Magic);
            header.WriteByte(Version);
            WriteUInt16(header, (ushort)nameBytes.Length);
            header.Write(nameBytes);
            header.Write(KeyIdOf(serverCertificate));
            WriteUInt16(header, checked((ushort)wrapped.Length));
            header.Write(wrapped);

            var headerBytes = header.ToArray();
            var nonce = new byte[NonceLength];
            RandomNumberGenerator.Fill(nonce);
            var tag = new byte[TagLength];
            var ciphertext = new byte[plaintext.Length];
            using (var aes = new AesGcm(key, TagLength))
                aes.Encrypt(nonce, plaintext, ciphertext, tag, headerBytes);

            var result = new byte[headerBytes.Length + NonceLength + TagLength + ciphertext.Length];
            var span = result.AsSpan();
            headerBytes.CopyTo(span);
            span = span[headerBytes.Length..];
            nonce.CopyTo(span);
            span = span[NonceLength..];
            tag.CopyTo(span);
            ciphertext.CopyTo(span[TagLength..]);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    // ------------------------------------------------------------------- чтение

    public static PayloadHeader ReadHeader(ReadOnlySpan<byte> payload) => Parse(payload, out _, out _);

    /// <summary>Расшифровка закрытым ключом сертификата сервера. Возвращает содержимое; имя файла — в header.</summary>
    public static byte[] Decrypt(ReadOnlySpan<byte> payload, X509Certificate2 certificate, out PayloadHeader header)
    {
        header = Parse(payload, out var wrapped, out var headerLength);

        if (!header.KeyId.AsSpan().SequenceEqual(KeyIdOf(certificate)))
            throw new UnauthorizedAccessException("Файл продукта зашифрован на другой сертификат сервера");

        using var rsa = certificate.GetRSAPrivateKey()
            ?? throw new CryptographicException("Сертификат сервера не содержит закрытого ключа RSA");

        byte[] key;
        try
        {
            key = rsa.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("Не удалось расшифровать ключ содержимого (" + ex.Message + ")", ex);
        }

        try
        {
            var rest = payload[headerLength..];
            var nonce = rest[..NonceLength];
            var tag = rest.Slice(NonceLength, TagLength);
            var ciphertext = rest[(NonceLength + TagLength)..];

            var plaintext = new byte[ciphertext.Length];
            using var aes = new AesGcm(key, TagLength);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, payload[..headerLength]);
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static PayloadHeader Parse(ReadOnlySpan<byte> payload, out byte[] wrapped, out int headerLength)
    {
        var reader = new Reader(payload);
        if (!reader.Read(Magic.Length).SequenceEqual(Magic))
            throw new InvalidDataException("Файл продукта имеет неизвестный формат");

        var version = reader.ReadByte();
        if (version != Version)
            throw new InvalidDataException("Неподдерживаемая версия файла продукта: " + version + " (нужна " + Version + ", перепакуйте)");

        var fileName = Encoding.UTF8.GetString(reader.Read(reader.ReadUInt16()));
        var keyId = reader.Read(KeyIdLength).ToArray();
        wrapped = reader.Read(reader.ReadUInt16()).ToArray();

        headerLength = reader.Position;
        if (payload.Length < headerLength + NonceLength + TagLength)
            throw new InvalidDataException("Файл продукта повреждён: неполные данные");

        return new PayloadHeader(fileName, keyId);
    }

    private static void WriteUInt16(Stream stream, ushort value)
    {
        Span<byte> buffer = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(buffer, value);
        stream.Write(buffer);
    }

    private ref struct Reader(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> _data = data;

        public int Position { get; private set; }

        public ReadOnlySpan<byte> Read(int count)
        {
            if (count < 0 || _data.Length - Position < count)
                throw new InvalidDataException("Файл продукта повреждён: неполный заголовок");

            var slice = _data.Slice(Position, count);
            Position += count;
            return slice;
        }

        public byte ReadByte() => Read(1)[0];

        public ushort ReadUInt16() => BinaryPrimitives.ReadUInt16LittleEndian(Read(2));
    }
}
