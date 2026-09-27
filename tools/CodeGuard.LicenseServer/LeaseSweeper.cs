using CodeGuard.LicenseServer.Licensing;

namespace CodeGuard.LicenseServer;

/// <summary>
/// Фоновая служба: периодически чистит просроченные аренды и перечитывает файл лицензий и его подпись
/// при изменении (так подхватывается подписанный файл, положенный после установки, — активация).
/// </summary>
public sealed class LeaseSweeper(LeaseManager leases, LicenseCatalog catalog, ILogger<LeaseSweeper> logger,
    LicenseServerOptions options) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("Сервер лицензий запущен. KeyId сервера: {ServerKeyId}. Ключ производителя: {Vendor}. TTL аренды: {Ttl}.",
            options.ServerKeyId, options.VendorKeyFingerprint, options.LeaseTtl);
        LogActivation(catalog.ActivationError);

        var lastWrite = FilesTimestamp();
        var lastSweep = DateTimeOffset.Now;

        while (!stoppingToken.IsCancellationRequested)
        {
            if (DateTimeOffset.Now - lastSweep >= options.SweepInterval)
            {
                lastSweep = DateTimeOffset.Now;
                var removed = leases.Sweep(lastSweep);
                if (removed > 0)
                    logger.LogInformation("Освобождено просроченных аренд: {Removed}. Активных: {Active}.", removed, leases.TotalActive);
            }

            var current = FilesTimestamp();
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

    private void LogActivation(string? error)
    {
        if (error == null)
            logger.LogInformation("Лицензии приняты (подпись производителя верна). Лицензий: {Count}.", catalog.Count);
        else
            logger.LogWarning("Сервер не активирован: {Error}. Продукты не выдаются до появления подписанного файла лицензий для KeyId {ServerKeyId}.",
                error, options.ServerKeyId);
    }

    /// <summary>Отметка изменения licenses.json и licenses.sig (важно и то, и другое).</summary>
    private (DateTime, DateTime) FilesTimestamp()
    {
        if (options.LicensesPath == null)
            return default;
        return (Stamp(options.LicensesPath), Stamp(LicenseCatalog.SignaturePathFor(options.LicensesPath)));

        static DateTime Stamp(string path)
        {
            try
            {
                return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : DateTime.MinValue;
            }
            catch
            {
                return DateTime.MinValue;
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

    /// <summary>KeyId сертификата сервера (hex): для него должен быть выпущен файл лицензий.</summary>
    public string ServerKeyId { get; init; } = string.Empty;

    /// <summary>Отпечаток встроенного ключа производителя (для журнала).</summary>
    public string VendorKeyFingerprint { get; init; } = string.Empty;
}
