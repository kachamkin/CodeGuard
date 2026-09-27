namespace CodeGuard.LicenseServer.Licensing;

/// <summary>
/// Один экземпляр сервера на ключ сервера в пределах компьютера. Иначе второй процесс с тем же ключом TPM
/// (копия каталога, копия exe, тот же exe на другом порту, вторая служба) вёл бы собственный учёт аренды,
/// и лимит подключений действовал бы в каждом экземпляре отдельно. Глобальный именованный мьютекс, имя — из KeyId:
/// охватывает все сеансы Windows; при завершении процесса (в т. ч. аварийном) Windows освобождает его сама.
/// </summary>
public sealed class SingleInstance : IDisposable
{
    private readonly Mutex _mutex;

    private SingleInstance(Mutex mutex) => _mutex = mutex;

    /// <summary>null — уже работает экземпляр с этим ключом (error объясняет).</summary>
    public static SingleInstance? TryAcquire(string serverKeyId, out string? error)
    {
        var name = @"Global\CodeGuardLicenseServer-" + serverKeyId;
        try
        {
            var mutex = new Mutex(initiallyOwned: false, name);
            bool acquired;
            try
            {
                acquired = mutex.WaitOne(0);
            }
            catch (AbandonedMutexException)
            {
                acquired = true; // прежний экземпляр завершился аварийно — владение перешло к нам
            }

            if (acquired)
            {
                error = null;
                return new SingleInstance(mutex);
            }

            mutex.Dispose();
        }
        catch (UnauthorizedAccessException)
        {
            // мьютекс создан другим экземпляром (например, службой под SYSTEM) и недоступен — он уже работает
        }

        error = "На этом компьютере уже работает сервер лицензий с этим ключом (KeyId " + serverKeyId +
                "). Для одного ключа сервера допускается один экземпляр.";
        return null;
    }

    public void Dispose()
    {
        try
        {
            _mutex.ReleaseMutex();
        }
        catch (ApplicationException)
        {
            // освобождение из другого потока — процесс всё равно завершается, Windows освободит мьютекс
        }

        _mutex.Dispose();
    }
}
