using CodeGuard.LicenseServer.Licensing;

namespace CodeGuard.LicenseServer;

/// <summary>Самопроверка ядра аренды без транспорта: лимит, продление, освобождение, TTL, срок лицензии.</summary>
internal static class SelfTest
{
    public static int Run()
    {
        var failures = 0;
        void Check(string name, bool ok)
        {
            Console.WriteLine((ok ? "[ OK ] " : "[FAIL] ") + name);
            if (!ok)
                failures++;
        }

        var today = DateOnly.FromDateTime(DateTime.Now);
        var catalog = new LicenseCatalog(new[]
        {
            new LicenseRecord("AA", "ООО Ромашка", today.AddYears(1), MaxConnections: 2),
            new LicenseRecord("BB", "Просрочен", today.AddDays(-1), MaxConnections: 0),
            new LicenseRecord("CC", "Безлимит", null, MaxConnections: 0),
        });
        var ttl = TimeSpan.FromMinutes(2);
        var leases = new LeaseManager(catalog, ttl);
        var t0 = DateTimeOffset.Now;

        // Лимит 2: два разных клиента — ок, третий — отказ
        var a = leases.Acquire("aa", "PC1", t0);
        var b = leases.Acquire("AA", "PC2", t0);
        Check("два подключения в пределах лимита", a.Granted && b.Granted && b.Active == 2);
        var c = leases.Acquire("AA", "PC3", t0);
        Check("третье — отказ по лимиту", !c.Granted && c.Reason.Contains("лимит"));

        // Тот же ИдентификаторКлиента НЕ объединяет аренды: каждый Acquire — отдельный слот (иначе обход лимита)
        var a2 = leases.Acquire("AA", "PC1", t0);
        Check("повтор того же ИдентификатораКлиента не даёт лишний слот сверх лимита", !a2.Granted && a2.Reason.Contains("лимит"));

        // Освобождение открывает слот
        Check("Release снимает аренду", leases.Release(a.LeaseId!, "AA"));
        var c2 = leases.Acquire("AA", "PC3", t0);
        Check("после освобождения третий проходит", c2.Granted && leases.ActiveCount("AA") == 2);

        // Просроченная лицензия — отказ
        var expired = leases.Acquire("BB", "PC1", t0);
        Check("просроченная лицензия — отказ", !expired.Granted && expired.Reason.Contains("истёк"));

        // Неизвестный ключ — отказ
        var unknown = leases.Acquire("ZZ", "PC1", t0);
        Check("неизвестный ключ — отказ", !unknown.Granted && unknown.Reason.Contains("Нет лицензии"));

        // Безлимит — много подключений
        var unlimitedOk = true;
        for (var i = 0; i < 10; i++)
            unlimitedOk &= leases.Acquire("CC", "PC" + i, t0).Granted;
        Check("безлимитная лицензия пускает много подключений", unlimitedOk && leases.ActiveCount("CC") == 10);

        // TTL: аренда истекает, слот освобождается
        var later = t0 + ttl + TimeSpan.FromSeconds(1);
        leases.Sweep(later);
        Check("Sweep удаляет все просроченные аренды", leases.TotalActive == 0);
        var afterExpiry = leases.Acquire("AA", "PC4", later);
        Check("после истечения TTL слот снова свободен", afterExpiry.Granted && leases.ActiveCount("AA") == 1);

        // Renew продлевает срок аренды; чужой ключ не может ни продлить, ни освободить
        var renewed = leases.Renew(afterExpiry.LeaseId!, "AA", later + TimeSpan.FromMinutes(1));
        Check("Renew продлевает аренду", renewed.Granted && renewed.Expires > afterExpiry.Expires);
        Check("Renew чужим ключом — отказ", !leases.Renew(afterExpiry.LeaseId!, "CC", later).Granted);
        Check("Release чужим ключом не снимает аренду", !leases.Release(afterExpiry.LeaseId!, "CC") && leases.ActiveCount("AA") == 1);

        // Список продуктов лицензии
        var scoped = new LicenseRecord("DD", "Только A", null, 0, new[] { "ProductA" });
        Check("лицензия с продуктами пускает к своему", scoped.AllowsProduct("producta"));
        Check("лицензия с продуктами не пускает к чужому", !scoped.AllowsProduct("ProductB"));
        Check("лицензия без списка пускает ко всем", catalog.Find("AA")!.AllowsProduct("Любой"));

        // Имена продуктов без путей
        Check("имя продукта с путём отвергается", !ProductCatalog.IsValidName("..\\x") && !ProductCatalog.IsValidName("a/b") && !ProductCatalog.IsValidName(".."));
        Check("обычное имя продукта допустимо", ProductCatalog.IsValidName("Secret-1.v2"));

        SignedLicenseChecks(Check);
        VersionAndExpiryChecks(Check);
        ClockChecks(Check);
        SingleInstanceChecks(Check);

        Console.WriteLine(failures == 0 ? "\nSelfTest OK" : $"\n{failures} проверок провалено");
        return failures == 0 ? 0 : 1;
    }

    /// <summary>
    /// Один экземпляр на ключ: второй захват из другого потока (для своего потока мьютекс повторно входим) —
    /// отказ; другой ключ — свой мьютекс; после освобождения ключ снова доступен.
    /// </summary>
    private static void SingleInstanceChecks(Action<string, bool> check)
    {
        var keyId = "SELFTEST" + Guid.NewGuid().ToString("N").ToUpperInvariant();

        static T OnOtherThread<T>(Func<T> action)
        {
            T result = default!;
            var thread = new Thread(() => result = action());
            thread.Start();
            thread.Join();
            return result;
        }

        using (var first = SingleInstance.TryAcquire(keyId, out _))
        {
            check("первый экземпляр захватывает ключ", first != null);
            check("второй экземпляр с тем же ключом — отказ", OnOtherThread(() =>
            {
                using var second = SingleInstance.TryAcquire(keyId, out var error);
                return second == null && error?.Contains("уже работает") == true;
            }));
            check("экземпляр с другим ключом не мешает", OnOtherThread(() =>
            {
                using var other = SingleInstance.TryAcquire(keyId + "X", out _);
                return other != null;
            }));
        }

        check("после завершения первого ключ снова доступен", OnOtherThread(() =>
        {
            using var again = SingleInstance.TryAcquire(keyId, out _);
            return again != null;
        }));
    }

    /// <summary>Подпись файла лицензий: временный ключ производителя, временный каталог.</summary>
    private static void SignedLicenseChecks(Action<string, bool> check)
    {
        var dir = Path.Combine(Path.GetTempPath(), "CodeGuard.SelfTest." + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            using var vendor = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            using var stranger = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            const string serverKeyId = "AB01";
            var path = Path.Combine(dir, "licenses.json");
            var sigPath = LicenseCatalog.SignaturePathFor(path);

            void Write(string boundTo, int maxConnections, System.Security.Cryptography.ECDsa signer)
            {
                var json = "{ \"serverKeyId\": \"" + boundTo + "\", \"licenses\": [ { \"keyId\": \"CC\", \"licensedTo\": \"T\", \"maxConnections\": " + maxConnections + " } ] }";
                var bytes = System.Text.Encoding.UTF8.GetBytes(json);
                File.WriteAllBytes(path, bytes);
                File.WriteAllText(sigPath, Convert.ToBase64String(signer.SignData(bytes, System.Security.Cryptography.HashAlgorithmName.SHA256)));
            }

            Write(serverKeyId, 5, vendor);
            var catalog = new LicenseCatalog(path, vendor, serverKeyId, ServerState.InMemory());
            check("подписанный файл принят", catalog.ActivationError == null && catalog.Find("cc")?.MaxConnections == 5);

            // Правка после подписи (поднять лимит) — подпись не сходится
            File.WriteAllText(path, File.ReadAllText(path).Replace("\"maxConnections\": 5", "\"maxConnections\": 500"));
            check("изменённый после подписи файл отвергнут", catalog.Reload() != null && catalog.Find("CC") == null);

            Write(serverKeyId, 5, stranger);
            check("подпись чужим ключом отвергнута", catalog.Reload() != null && catalog.Count == 0);

            Write("FFFF", 5, vendor);
            check("файл для другого сервера отвергнут", catalog.Reload()?.Contains("другого сервера") == true);

            Write(serverKeyId, 7, vendor);
            File.Delete(sigPath);
            check("файл без подписи отвергнут", catalog.Reload()?.Contains("не подписан") == true);

            Write(serverKeyId, 7, vendor);
            check("после появления подписи сервер активируется на ходу", catalog.Reload() == null && catalog.Find("CC")?.MaxConnections == 7);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>Версия файла лицензий (защита от отката) и срок действия самого файла (fileExpires).</summary>
    private static void VersionAndExpiryChecks(Action<string, bool> check)
    {
        var dir = Path.Combine(Path.GetTempPath(), "CodeGuard.SelfTest.V." + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            using var vendor = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            const string serverKeyId = "AB01";
            var path = Path.Combine(dir, "licenses.json");
            var sigPath = LicenseCatalog.SignaturePathFor(path);

            void Write(long version, string? fileExpires, int maxConnections)
            {
                var expires = fileExpires == null ? string.Empty : "\"fileExpires\": \"" + fileExpires + "\", ";
                var json = "{ \"serverKeyId\": \"" + serverKeyId + "\", \"version\": " + version + ", " + expires +
                           "\"licenses\": [ { \"keyId\": \"CC\", \"maxConnections\": " + maxConnections + " } ] }";
                var bytes = System.Text.Encoding.UTF8.GetBytes(json);
                File.WriteAllBytes(path, bytes);
                File.WriteAllText(sigPath, Convert.ToBase64String(vendor.SignData(bytes, System.Security.Cryptography.HashAlgorithmName.SHA256)));
            }

            var state = ServerState.InMemory();

            Write(3, null, 5);
            var catalog = new LicenseCatalog(path, vendor, serverKeyId, state);
            check("версия 3 принята", catalog.ActivationError == null && state.HighestVersion == 3);

            Write(2, null, 500); // подписанный, но старее — откат
            check("откат к версии 2 отвергнут", catalog.Reload()?.Contains("откат") == true);

            Write(3, null, 9); // та же версия — можно (переиздание тех же условий)
            check("та же версия 3 принимается", catalog.Reload() == null && catalog.Find("CC")?.MaxConnections == 9);

            Write(4, null, 1); // новее — принимается, планка поднимается
            check("версия 4 принята, планка поднята", catalog.Reload() == null && state.HighestVersion == 4);
            Write(3, null, 500);
            check("после версии 4 версия 3 уже откат", catalog.Reload()?.Contains("откат") == true);

            var yesterday = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-1).ToString("yyyy-MM-dd");
            var nextYear = DateOnly.FromDateTime(DateTime.UtcNow).AddYears(1).ToString("yyyy-MM-dd");
            Write(5, nextYear, 2);
            check("файл со сроком в будущем принят", catalog.Reload() == null);
            Write(6, yesterday, 2);
            check("просроченный файл лицензий отвергнут", catalog.Reload()?.Contains("срок действия файла") == true);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>Защита от перевода часов назад: ObserveTime.</summary>
    private static void ClockChecks(Action<string, bool> check)
    {
        var state = ServerState.InMemory();
        var skew = TimeSpan.FromHours(1);
        var t0 = DateTimeOffset.UtcNow;

        check("время идёт вперёд — ок", state.ObserveTime(t0, skew, out _) && state.ObserveTime(t0 + TimeSpan.FromMinutes(10), skew, out _));
        check("небольшая правка в пределах допуска — ок", state.ObserveTime(t0 + TimeSpan.FromMinutes(10) - TimeSpan.FromMinutes(30), skew, out _) && state.ClockError == null);
        check("перевод назад на сутки — отказ", !state.ObserveTime(t0 - TimeSpan.FromDays(1), skew, out var err) && err!.Contains("назад"));
        check("ClockError выставлен", state.ClockError != null);
        check("возврат времени вперёд снимает отказ", state.ObserveTime(t0 + TimeSpan.FromMinutes(11), skew, out _) && state.ClockError == null);
    }
}
