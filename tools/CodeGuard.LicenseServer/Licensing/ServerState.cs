using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace CodeGuard.LicenseServer.Licensing;

/// <summary>
/// Небольшое состояние сервера, устойчивое к перезапуску и переустановке: наибольшая принятая версия файла
/// лицензий (защита от отката к старому подписанному файлу) и последнее виденное время (защита от перевода
/// системных часов назад). Файл подписан ключом сервера из TPM, поэтому вручную понизить значения нельзя —
/// подпись не сойдётся. Полное удаление файла сбрасывает состояние (это ограничивают срок действия файла
/// лицензий fileExpires и допуск по времени), но подделать более низкую версию/время без ключа TPM невозможно.
/// Хранится в %ProgramData%\CodeGuard\state по KeyId сервера — общий для всех экземпляров и переустановок.
/// </summary>
public sealed class ServerState
{
    private static readonly TimeSpan PersistTimeStep = TimeSpan.FromMinutes(1);

    private readonly string _path;
    private readonly RSA _sign;
    private readonly object _gate = new();

    private long _version;
    private DateTimeOffset _lastSeenUtc;
    private DateTimeOffset _persistedLastSeen;
    private string? _clockError;

    private ServerState(string path, RSA sign, long version, DateTimeOffset lastSeenUtc)
    {
        _path = path;
        _sign = sign;
        _version = version;
        _lastSeenUtc = lastSeenUtc;
        _persistedLastSeen = lastSeenUtc;
    }

    /// <summary>Состояние в памяти без записи на диск и без подписи (для самопроверки/тестов).</summary>
    public static ServerState InMemory(long version = 0) =>
        new(string.Empty, RSA.Create(2048), version, DateTimeOffset.UtcNow);

    public long HighestVersion { get { lock (_gate) return _version; } }

    public DateTimeOffset LastSeenUtc { get { lock (_gate) return _lastSeenUtc; } }

    /// <summary>null — часы в порядке; иначе описание того, что часы переведены назад (обновляется ObserveTime).</summary>
    public string? ClockError { get { lock (_gate) return _clockError; } }

    public static string DefaultDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CodeGuard", "state");

    /// <summary>
    /// Загружает состояние для сертификата сервера. Файл подписан его ключом; при отсутствии или неверной подписи —
    /// начальное состояние (версия 0, время «сейчас»). Логирует, годен ли файл (для журнала службы).
    /// </summary>
    public static ServerState Load(string directory, string serverKeyId, X509Certificate2 certificate, DateTimeOffset now, out string? note)
    {
        var sign = certificate.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("У сертификата сервера нет закрытого ключа RSA для состояния");
        var path = Path.Combine(directory, serverKeyId + ".state");
        note = null;

        try
        {
            if (File.Exists(path))
            {
                var raw = File.ReadAllBytes(path);
                if (TryParse(raw, sign, out var version, out var lastSeen))
                    return new ServerState(path, sign, version, lastSeen); // сравнение с часами — в ObserveTime

                note = "файл состояния повреждён или подделан — сброшен (версия 0)";
            }
        }
        catch (Exception ex)
        {
            note = "не удалось прочитать файл состояния: " + ex.Message;
        }

        var state = new ServerState(path, sign, 0, now);
        state.Persist();
        return state;
    }

    /// <summary>Принять версию файла лицензий. false — откат (версия меньше уже принятой).</summary>
    public bool TryAcceptVersion(long fileVersion, out string? error)
    {
        lock (_gate)
        {
            if (fileVersion < _version)
            {
                error = "версия файла лицензий (" + fileVersion + ") ниже уже принятой (" + _version +
                        ") — откат к старому файлу запрещён";
                return false;
            }

            error = null;
            if (fileVersion > _version)
            {
                _version = fileVersion;
                Persist();
            }

            return true;
        }
    }

    /// <summary>
    /// Отметить текущее время. false — часы переведены назад более чем на skew относительно виденного ранее.
    /// Иначе запоминает максимум (запись на диск — не чаще раза в минуту).
    /// </summary>
    public bool ObserveTime(DateTimeOffset now, TimeSpan skew, out string? error)
    {
        lock (_gate)
        {
            if (now < _lastSeenUtc - skew)
            {
                error = "системные часы переведены назад (сейчас " + now.UtcDateTime.ToString("u") +
                        ", ранее было " + _lastSeenUtc.UtcDateTime.ToString("u") + ")";
                _clockError = error;
                return false;
            }

            error = null;
            _clockError = null;
            if (now > _lastSeenUtc)
            {
                _lastSeenUtc = now;
                if (_lastSeenUtc - _persistedLastSeen >= PersistTimeStep)
                    Persist();
            }

            return true;
        }
    }

    private void Persist()
    {
        if (_path.Length == 0)
            return; // режим в памяти

        // формат: payload UTF-8 "version=<n>\nlastSeenUtc=<ticks>\n", затем подпись RSA/SHA-256 (PKCS#1)
        var payload = Encoding.UTF8.GetBytes("version=" + _version + "\nlastSeenUtc=" + _lastSeenUtc.UtcTicks + "\n");
        var signature = _sign.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        using var buffer = new MemoryStream();
        buffer.Write(BitConverter.GetBytes(payload.Length));
        buffer.Write(payload);
        buffer.Write(signature);

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var temp = _path + ".tmp";
            File.WriteAllBytes(temp, buffer.ToArray());
            File.Move(temp, _path, overwrite: true);
            _persistedLastSeen = _lastSeenUtc;
        }
        catch
        {
            // не удалось записать — состояние останется в памяти; при перезапуске откатится к прошлому файлу
        }
    }

    private static bool TryParse(byte[] raw, RSA sign, out long version, out DateTimeOffset lastSeen)
    {
        version = 0;
        lastSeen = default;
        if (raw.Length < 4)
            return false;

        var length = BitConverter.ToInt32(raw, 0);
        if (length < 0 || 4 + length > raw.Length)
            return false;

        var payload = raw.AsSpan(4, length).ToArray();
        var signature = raw.AsSpan(4 + length).ToArray();
        if (!sign.VerifyData(payload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            return false;

        long? v = null, ticks = null;
        foreach (var line in Encoding.UTF8.GetString(payload).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = line.IndexOf('=');
            if (eq <= 0)
                continue;
            var key = line[..eq];
            if (!long.TryParse(line[(eq + 1)..], out var num))
                continue;
            if (key == "version") v = num;
            else if (key == "lastSeenUtc") ticks = num;
        }

        if (v == null || ticks == null || ticks < 0 || ticks > DateTimeOffset.MaxValue.UtcTicks)
            return false;

        version = v.Value;
        lastSeen = new DateTimeOffset(ticks.Value, TimeSpan.Zero);
        return true;
    }
}
