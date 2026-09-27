using CodeGuard.LicenseServer.Licensing;

namespace CodeGuard.LicenseServer;

/// <summary>
/// Фоновая служба: периодически чистит просроченные аренды и перечитывает файл лицензий и его подпись
/// при изменении (так подхватывается подписанный файл, положенный после установки, — активация).
/// </summary>
public sealed class LeaseSweeper(LeaseManager leases, LicenseCatalog catalog, ServerState state,
    ILogger<LeaseSweeper> logger, LicenseServerOptions options) : BackgroundService
{
    // Допуск на законные подвижки часов (NTP, ручная правка); перевод для продления лицензий заметно больше
    private static readonly TimeSpan ClockSkew = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("Сервер лицензий запущен. KeyId сервера: {ServerKeyId}. Ключ производителя: {Vendor}. TTL аренды: {Ttl}.",
            options.ServerKeyId, options.VendorKeyFingerprint, options.LeaseTtl);
        LogActivation(catalog.ActivationError);
        CheckClock();

        var lastWrite = FilesSignature();
        var lastSweep = DateTimeOffset.Now;

        while (!stoppingToken.IsCancellationRequested)
        {
            var wasClockError = state.ClockError;
            state.ObserveTime(DateTimeOffset.UtcNow, ClockSkew, out _);
            if (state.ClockError != wasClockError)
                CheckClock();

            if (DateTimeOffset.Now - lastSweep >= options.SweepInterval)
            {
                lastSweep = DateTimeOffset.Now;
                var removed = leases.Sweep(lastSweep);
                if (removed > 0)
                    logger.LogInformation("Освобождено просроченных аренд: {Removed}. Активных: {Active}.", removed, leases.TotalActive);
            }

            var current = FilesSignature();
            if (current != lastWrite)
            {
                lastWrite = current;
                LogActivation(catalog.Reload());
            }

            try
            {
                await Task.Delay(options.FileCheckInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        logger.LogInformation("Сервер лицензий остановлен.");
    }

    private void CheckClock()
    {
        if (state.ClockError is { } error)
            logger.LogWarning("Часы: {Error}. Продукты не выдаются, пока время не вернётся вперёд.", error);
        else
            logger.LogInformation("Часы в порядке (последнее время {LastSeen:u}).", state.LastSeenUtc.UtcDateTime);
    }

    private void LogActivation(string? error)
    {
        if (error == null)
            logger.LogInformation("Лицензии приняты (подпись производителя верна). Лицензий: {Count}.", catalog.Count);
        else
            logger.LogWarning("Сервер не активирован: {Error}. Продукты не выдаются до появления подписанного файла лицензий для KeyId {ServerKeyId}.",
                error, options.ServerKeyId);
    }

    /// <summary>
    /// Признак содержимого licenses.json и licenses.sig — SHA-256 обоих файлов. По времени/размеру полагаться нельзя:
    /// при быстрой замене (откат к другой версии) метка времени NTFS может совпасть, а длина у соседних версий равна.
    /// Файлы крошечные, хэш дешёвый.
    /// </summary>
    private string FilesSignature()
    {
        if (options.LicensesPath == null)
            return string.Empty;
        return Hash(options.LicensesPath) + "|" + Hash(LicenseCatalog.SignaturePathFor(options.LicensesPath));

        static string Hash(string path)
        {
            try
            {
                return File.Exists(path)
                    ? Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path)))
                    : "-";
            }
            catch
            {
                return "?";
            }
        }
    }
}

/// <summary>Настройки сервера.</summary>
public sealed class LicenseServerOptions
{
    public string? LicensesPath { get; init; }
    public TimeSpan LeaseTtl { get; init; } = TimeSpan.FromMinutes(2);
    public TimeSpan SweepInterval { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Как часто проверять изменение licenses.json / licenses.sig.</summary>
    public TimeSpan FileCheckInterval { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Порт TLS-слушателя.</summary>
    public int Port { get; init; } = 9773;

    /// <summary>Слушать на всех интерфейсах (true) или только на localhost (false, по умолчанию).</summary>
    public bool BindAny { get; init; }

    /// <summary>Максимум одновременных TCP-соединений (защита от исчерпания ресурсов).</summary>
    public int MaxConnectionsTotal { get; init; } = 500;

    /// <summary>Максимум одновременных соединений с одного адреса.</summary>
    public int MaxConnectionsPerAddress { get; init; } = 50;

    /// <summary>KeyId сертификата сервера (hex): для него должен быть выпущен файл лицензий.</summary>
    public string ServerKeyId { get; init; } = string.Empty;

    /// <summary>Отпечаток встроенного ключа производителя (для журнала).</summary>
    public string VendorKeyFingerprint { get; init; } = string.Empty;
}
