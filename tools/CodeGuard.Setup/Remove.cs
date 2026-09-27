namespace CodeGuard.Setup;

/// <summary>
/// Действие удаления: остановить и удалить службу.
///   --purge 1        удалить сгенерированные при установке данные (продукты, лицензии, server.cer, activation.txt) —
///                    при удалении; при обновлении версии их не трогают (ключ TPM тот же, лицензии остаются в силе);
///   --remove-cert 1  удалить и ключ сервера из TPM вместе с сертификатом (по умолчанию остаётся: переустановка
///                    на этой машине сохранит server.cer у клиентов и действующий файл лицензий).
/// </summary>
internal static class Remove
{
    private static readonly string[] GeneratedFiles = { "licenses.json", "licenses.sig", "activation.txt", "server.cer" };

    public static int Run(Options options, SetupLog log)
    {
        var serviceName = options.Get("service-name") ?? "CodeGuardLicense";
        try
        {
            WindowsService.Remove(serviceName);
            log.Info("Служба " + serviceName + " остановлена и удалена");
        }
        catch (Exception ex)
        {
            log.Info("Не удалось удалить службу " + serviceName + ": " + ex.Message);
        }

        if (Flag(options, "purge"))
        {
            var installDir = options.Get("install-dir") ?? AppContext.BaseDirectory;
            try
            {
                foreach (var name in GeneratedFiles)
                    File.Delete(Path.Combine(installDir, name));
                var products = Path.Combine(installDir, "products");
                if (Directory.Exists(products))
                    Directory.Delete(products, recursive: true);
                log.Info("Данные сервера (продукты, лицензии, server.cer) удалены из " + installDir);
            }
            catch (Exception ex)
            {
                log.Info("Не удалось удалить данные сервера: " + ex.Message);
            }
        }

        if (Flag(options, "remove-cert"))
        {
            try
            {
                var keyId = ServerCert.RemoveFromTpm(options.Get("key-name") ?? ServerCert.DefaultKeyName);
                if (keyId != null)
                {
                    log.Info("Ключ сервера удалён из TPM, сертификат — из LocalMachine\\My");
                    // Состояние (защита от отката/часов) осмысленно только при этом ключе — убираем вместе с ним
                    var stateDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CodeGuard", "state");
                    foreach (var suffix in new[] { ".state", ".state.tmp" })
                        File.Delete(Path.Combine(stateDir, keyId + suffix));
                }
                else
                {
                    log.Info("Ключа сервера в TPM нет");
                }
            }
            catch (Exception ex)
            {
                log.Info("Не удалось удалить ключ сервера из TPM: " + ex.Message);
            }
        }

        // Удаление не должно прерывать деинсталляцию — всегда успех
        return 0;
    }

    private static bool Flag(Options options, string name) => options.Get(name) is "1" or "true";
}
