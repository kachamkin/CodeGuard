namespace CodeGuard.LicenseServer.Licensing;

/// <summary>Итог запроса аренды. Granted — выдана ли; при отказе Reason поясняет причину.</summary>
public sealed record LeaseResult(bool Granted, string? LeaseId, DateTimeOffset Expires, int Active, int Max, string Reason)
{
    public static LeaseResult Deny(string reason, int active, int max) => new(false, null, default, active, max, reason);
}

/// <summary>
/// Учёт аренды подключений по лицензиям. Клиент (компонента от имени сеанса 1С) берёт аренду по KeyId
/// своего сертификата; сервер проверяет наличие лицензии, срок и число уже занятых слотов. Аренда живёт
/// ограниченное время (TTL) и продлевается heartbeat'ом — если клиент пропал, слот освобождается сам.
/// Повторный запрос тем же клиентом по тому же ключу не занимает второй слот, а продлевает имеющийся.
/// Класс потокобезопасен.
/// </summary>
public sealed class LeaseManager(LicenseCatalog catalog, TimeSpan ttl)
{
    private readonly object _gate = new();
    private readonly Dictionary<string, Lease> _leases = new(StringComparer.Ordinal);

    private sealed record Lease(string LeaseId, string KeyId, string ClientId, DateTimeOffset Expires);

    public TimeSpan Ttl => ttl;

    /// <summary>Запросить аренду для KeyId от имени клиента (например, «МАШИНА\сеанс»).</summary>
    public LeaseResult Acquire(string keyId, string clientId, DateTimeOffset now)
    {
        keyId = keyId.Trim().ToUpperInvariant();
        lock (_gate)
        {
            SweepLocked(now);

            var license = catalog.Find(keyId);
            if (license == null)
                return LeaseResult.Deny("Нет лицензии для этого сертификата", 0, 0);
            if (license.IsExpired(DateOnly.FromDateTime(now.LocalDateTime)))
                return LeaseResult.Deny("Срок действия лицензии истёк " + license.Expires!.Value.ToString("dd.MM.yyyy"), 0, license.MaxConnections);

            // Тот же клиент по тому же ключу — продлеваем, а не занимаем второй слот
            var existing = _leases.Values.FirstOrDefault(l => l.KeyId == keyId && l.ClientId == clientId);
            if (existing != null)
            {
                var renewed = existing with { Expires = now + ttl };
                _leases[renewed.LeaseId] = renewed;
                return Grant(renewed, keyId, license.MaxConnections);
            }

            var active = CountActive(keyId);
            if (license.MaxConnections > 0 && active >= license.MaxConnections)
                return LeaseResult.Deny("Превышен лимит подключений (" + license.MaxConnections + ")", active, license.MaxConnections);

            var lease = new Lease(Guid.NewGuid().ToString("N"), keyId, clientId, now + ttl);
            _leases[lease.LeaseId] = lease;
            return Grant(lease, keyId, license.MaxConnections);
        }
    }

    /// <summary>Продлить аренду (heartbeat). Granted=false, если аренда неизвестна или уже истекла.</summary>
    public LeaseResult Renew(string leaseId, string keyId, DateTimeOffset now)
    {
        keyId = keyId.Trim().ToUpperInvariant();
        lock (_gate)
        {
            SweepLocked(now);
            if (!_leases.TryGetValue(leaseId, out var lease) || lease.KeyId != keyId)
                return LeaseResult.Deny("Аренда не найдена или истекла — запросите заново", 0, 0);

            var license = catalog.Find(lease.KeyId);
            if (license == null || license.IsExpired(DateOnly.FromDateTime(now.LocalDateTime)))
            {
                _leases.Remove(leaseId);
                return LeaseResult.Deny("Лицензия отозвана или истекла", 0, 0);
            }

            var renewed = lease with { Expires = now + ttl };
            _leases[leaseId] = renewed;
            return Grant(renewed, lease.KeyId, license.MaxConnections);
        }
    }

    /// <summary>Освободить аренду своего ключа. true — была и удалена.</summary>
    public bool Release(string leaseId, string keyId)
    {
        keyId = keyId.Trim().ToUpperInvariant();
        lock (_gate)
            return _leases.TryGetValue(leaseId, out var lease) && lease.KeyId == keyId && _leases.Remove(leaseId);
    }

    /// <summary>Удалить просроченные аренды. Возвращает, сколько удалено.</summary>
    public int Sweep(DateTimeOffset now)
    {
        lock (_gate)
            return SweepLocked(now);
    }

    /// <summary>Число активных аренд по ключу (для диагностики).</summary>
    public int ActiveCount(string keyId)
    {
        keyId = keyId.Trim().ToUpperInvariant();
        lock (_gate)
            return CountActive(keyId);
    }

    public int TotalActive
    {
        get { lock (_gate) return _leases.Count; }
    }

    private int SweepLocked(DateTimeOffset now)
    {
        var expired = _leases.Where(kv => kv.Value.Expires <= now).Select(kv => kv.Key).ToList();
        foreach (var id in expired)
            _leases.Remove(id);
        return expired.Count;
    }

    private int CountActive(string keyId)
    {
        var count = 0;
        foreach (var lease in _leases.Values)
            if (lease.KeyId == keyId)
                count++;
        return count;
    }

    private LeaseResult Grant(Lease lease, string keyId, int max) =>
        new(true, lease.LeaseId, lease.Expires, CountActive(keyId), max, "OK");
}
