using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CodeGuard.LicenseServer.Licensing;

/// <summary>
/// Лицензия в каталоге сервера. KeyId — SHA-256 открытого ключа клиентского сертификата в hex (его печатает
/// CodeGuard.Pack newcert; сервер берёт его из сертификата, предъявленного во взаимном TLS).
/// Expires — последний день действия (включительно), null — бессрочно.
/// MaxConnections — максимум одновременных подключений (0 — без ограничения).
/// Products — разрешённые продукты; пусто — все.
/// </summary>
public sealed record LicenseRecord(string KeyId, string LicensedTo, DateOnly? Expires, int MaxConnections,
    IReadOnlyList<string>? Products = null)
{
    public bool IsExpired(DateOnly today) => Expires is { } expires && today > expires;

    public bool AllowsProduct(string product) =>
        Products is not { Count: > 0 } || Products.Contains(product, StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// Каталог лицензий из licenses.json. Файл принимается только с действительной подписью производителя
/// (licenses.sig рядом, ECDSA P-256/SHA-256 над байтами файла) и только если его serverKeyId совпадает с KeyId
/// сертификата этого сервера. Иначе сервер «не активирован»: каталог пуст, ActivationError объясняет причину.
/// Файл перечитывается на ходу (Reload) — так подхватывается подписанный файл, положенный после установки.
/// </summary>
public sealed partial class LicenseCatalog
{
    private readonly string? _path;
    private readonly ECDsa? _vendorKey;
    private readonly string _serverKeyId = string.Empty;
    private readonly ServerState? _serverState;
    private volatile State _state;

    private sealed record State(IReadOnlyDictionary<string, LicenseRecord> ByKeyId, string? ActivationError);

    // Генератор исходного кода (без рефлексии) — совместимо с NativeAOT
    [JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true, ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true)]
    [JsonSerializable(typeof(LicenseFile))]
    private sealed partial class LicenseJsonContext : JsonSerializerContext;

    /// <summary>
    /// Каталог из подписанного файла. serverState — защита от отката к старому подписанному файлу (по version)
    /// и учёт срока действия самого файла (fileExpires). Ошибки активации не бросаются — см. ActivationError.
    /// </summary>
    public LicenseCatalog(string path, ECDsa vendorKey, string serverKeyId, ServerState serverState)
    {
        _path = path;
        _vendorKey = vendorKey;
        _serverKeyId = Normalize(serverKeyId);
        _serverState = serverState;
        _state = Load();
    }

    /// <summary>Каталог из готового списка без подписи (для самопроверки/тестов).</summary>
    public LicenseCatalog(IEnumerable<LicenseRecord> licenses)
    {
        _state = new State(Index(licenses), null);
    }

    public int Count => _state.ByKeyId.Count;

    /// <summary>null — сервер активирован; иначе причина, по которой лицензии не приняты.</summary>
    public string? ActivationError => _state.ActivationError;

    public string SignaturePath => SignaturePathFor(_path ?? "licenses.json");

    public static string SignaturePathFor(string licensesPath) => Path.ChangeExtension(licensesPath, ".sig");

    public LicenseRecord? Find(string keyId) =>
        _state.ByKeyId.TryGetValue(Normalize(keyId), out var record) ? record : null;

    /// <summary>Перечитывает файл и подпись. Возвращает новое состояние активации (null — активирован).</summary>
    public string? Reload()
    {
        if (_path != null)
            _state = Load();
        return _state.ActivationError;
    }

    private State Load()
    {
        try
        {
            if (!File.Exists(_path))
                return NotActivated("нет файла лицензий " + _path);

            var content = File.ReadAllBytes(_path!);
            var signaturePath = SignaturePathFor(_path!);
            if (!File.Exists(signaturePath))
                return NotActivated("файл лицензий не подписан (нет " + Path.GetFileName(signaturePath) + ")");

            byte[] signature;
            try
            {
                signature = Convert.FromBase64String(File.ReadAllText(signaturePath).Trim());
            }
            catch (FormatException)
            {
                return NotActivated("повреждена подпись " + Path.GetFileName(signaturePath));
            }

            if (!_vendorKey!.VerifyData(content, signature, HashAlgorithmName.SHA256))
                return NotActivated("подпись файла лицензий недействительна (файл изменён или подписан не тем ключом)");

            var file = JsonSerializer.Deserialize(content, LicenseJsonContext.Default.LicenseFile)
                ?? throw new InvalidDataException("пустой файл лицензий");

            if (!string.Equals(Normalize(file.ServerKeyId ?? string.Empty), _serverKeyId, StringComparison.Ordinal))
                return NotActivated("файл лицензий выпущен для другого сервера (serverKeyId " + file.ServerKeyId + ", у этого сервера " + _serverKeyId + ")");

            // Срок действия самого файла лицензий (не путать со сроком отдельных лицензий): ограничивает окно отката
            if (file.FileExpires is { } fileExpires && DateOnly.FromDateTime(DateTime.UtcNow) > fileExpires)
                return NotActivated("срок действия файла лицензий истёк " + fileExpires.ToString("dd.MM.yyyy") + " — нужен новый подписанный файл");

            // Защита от отката: версия файла не может быть ниже уже принятой этим сервером
            if (_serverState != null && !_serverState.TryAcceptVersion(file.Version, out var rollback))
                return NotActivated(rollback!);

            return new State(Index(Parse(file)), null);
        }
        catch (Exception ex)
        {
            return NotActivated(ex.Message);
        }
    }

    private static State NotActivated(string reason) =>
        new(new Dictionary<string, LicenseRecord>(StringComparer.Ordinal), reason);

    private static IEnumerable<LicenseRecord> Parse(LicenseFile file) =>
        (file.Licenses ?? new List<LicenseDto>()).Select(dto =>
        {
            if (string.IsNullOrWhiteSpace(dto.KeyId))
                throw new InvalidDataException("В лицензии не указан keyId");
            if (dto.MaxConnections < 0)
                throw new InvalidDataException("maxConnections не может быть отрицательным (KeyId " + dto.KeyId + ")");

            return new LicenseRecord(dto.KeyId, dto.LicensedTo ?? string.Empty, dto.Expires, dto.MaxConnections,
                dto.Products?.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()).ToArray());
        }).ToList();

    private static IReadOnlyDictionary<string, LicenseRecord> Index(IEnumerable<LicenseRecord> licenses)
    {
        var map = new Dictionary<string, LicenseRecord>(StringComparer.Ordinal);
        foreach (var license in licenses)
            map[Normalize(license.KeyId)] = license;
        return map;
    }

    private static string Normalize(string keyId) => keyId.Trim().ToUpperInvariant();

    private sealed class LicenseFile
    {
        public string? ServerKeyId { get; init; }
        public long Version { get; init; }
        public DateOnly? FileExpires { get; init; }
        public List<LicenseDto>? Licenses { get; init; }
    }

    private sealed class LicenseDto
    {
        public string? KeyId { get; init; }
        public string? LicensedTo { get; init; }
        public DateOnly? Expires { get; init; }
        public int MaxConnections { get; init; }
        public List<string>? Products { get; init; }
    }
}
