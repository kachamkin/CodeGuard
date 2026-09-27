using System.Text;
using CodeGuard.Setup;

// Только Windows: TPM (Platform Crypto Provider), хранилище сертификатов компьютера, службы
[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

// CodeGuard.Setup provision --install-dir <каталог> ... | remove --install-dir <каталог> [--remove-cert]
// Вызывается MSI (отложенные действия с правами SYSTEM); журнал — %ProgramData%\CodeGuard\setup.log.
Console.OutputEncoding = Encoding.UTF8;

if (args.Length == 0)
{
    Console.Error.WriteLine("Использование: CodeGuard.Setup provision|remove --install-dir <каталог> [параметры]");
    return 2;
}

var options = Options.Parse(args.AsSpan(1));
var log = new SetupLog();
try
{
    return args[0].ToLowerInvariant() switch
    {
        "provision" => Provision.Run(options, log),
        "remove" => Remove.Run(options, log),
        _ => log.Fail("Неизвестная команда: " + args[0]),
    };
}
catch (Exception ex)
{
    return log.Fail(ex.Message);
}
finally
{
    log.Dispose();
}
