using System.Diagnostics;

namespace CodeGuard.Obfuscator.Epf;

/// <summary>
/// Разбор и сборка внешних обработок/отчётов (.epf/.erf) Конфигуратором 1С:
///   dump:  DESIGNER /F &lt;ИБ&gt; /DumpExternalDataProcessorOrReportToFiles &lt;каталог&gt; &lt;файл&gt;
///   build: DESIGNER /F &lt;ИБ&gt; /LoadExternalDataProcessorOrReportFromFiles &lt;корневой xml&gt; &lt;файл&gt;
/// Если ИБ не задана, создаётся временная пустая (для обработок без реквизитов ссылочных типов этого достаточно;
/// иначе укажите свою базу — ссылочные типы в пустой базе теряются).
/// </summary>
public sealed class DesignerRunner : IDisposable
{
    private readonly string _platform;
    private readonly string _connection; // аргумент /F или /S
    private readonly bool _server;
    private readonly string? _user;
    private readonly string? _password;
    private readonly string? _tempInfoBase;
    private readonly int _timeoutSec;

    private DesignerRunner(string platform, string connection, bool server, string? user, string? password, string? tempInfoBase, int timeoutSec)
    {
        _platform = platform;
        _connection = connection;
        _server = server;
        _user = user;
        _password = password;
        _tempInfoBase = tempInfoBase;
        _timeoutSec = timeoutSec;
    }

    public bool UsesTemporaryInfoBase => _tempInfoBase != null;

    public static DesignerRunner Create(string? platform, string? infoBasePath, string? server, string? user, string? password, int timeoutSec = 300)
    {
        var exe = ResolvePlatform(platform);

        if (!string.IsNullOrEmpty(server))
            return new DesignerRunner(exe, server, server: true, user, password, null, timeoutSec);

        if (!string.IsNullOrEmpty(infoBasePath))
            return new DesignerRunner(exe, Path.GetFullPath(infoBasePath), server: false, user, password, null, timeoutSec);

        var temp = Path.Combine(Path.GetTempPath(), "CodeGuard.Obfuscator", "ib-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        var (ok, log) = Run(exe, ["CREATEINFOBASE", $"File=\"{temp}\""], null, null, timeoutSec);
        if (!ok)
            throw new InvalidOperationException("Не удалось создать временную информационную базу:\n" + log);

        return new DesignerRunner(exe, temp, server: false, user, password, temp, timeoutSec);
    }

    public void Dump(string epfFile, string outputDir)
    {
        if (!File.Exists(epfFile))
            throw new FileNotFoundException("Файл обработки не найден: " + epfFile);

        Directory.CreateDirectory(outputDir);
        var args = DesignerArgs();
        args.AddRange(["/DumpExternalDataProcessorOrReportToFiles", $"\"{Path.GetFullPath(outputDir)}\"", $"\"{Path.GetFullPath(epfFile)}\""]);
        var (ok, log) = Run(_platform, args, _user, _password, _timeoutSec);
        if (!ok || !HasFiles(outputDir))
            throw new InvalidOperationException($"Разбор {Path.GetFileName(epfFile)} не удался:\n{log}");
    }

    public void Build(string rootXml, string epfFile)
    {
        if (!File.Exists(rootXml))
            throw new FileNotFoundException("Корневой XML исходников не найден: " + rootXml);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(epfFile))!);
        var args = DesignerArgs();
        args.AddRange(["/LoadExternalDataProcessorOrReportFromFiles", $"\"{Path.GetFullPath(rootXml)}\"", $"\"{Path.GetFullPath(epfFile)}\""]);
        var (ok, log) = Run(_platform, args, _user, _password, _timeoutSec);
        if (!ok || !File.Exists(epfFile))
            throw new InvalidOperationException($"Сборка {Path.GetFileName(epfFile)} не удалась:\n{log}");
    }

    /// <summary>Корневой XML выгруженного дерева — единственный .xml в корне каталога.</summary>
    public static string FindRootXml(string dumpDir)
    {
        var files = Directory.GetFiles(dumpDir, "*.xml", SearchOption.TopDirectoryOnly);
        return files.Length switch
        {
            1 => files[0],
            0 => throw new InvalidOperationException("В выгруженных исходниках нет корневого XML: " + dumpDir),
            _ => throw new InvalidOperationException("В корне исходников несколько XML — не могу выбрать корневой: " + dumpDir),
        };
    }

    private List<string> DesignerArgs()
    {
        var args = new List<string> { "DESIGNER" };
        if (_server)
            args.AddRange(["/S", $"\"{_connection}\""]);
        else
            args.AddRange(["/F", $"\"{_connection}\""]);
        args.AddRange(["/DisableStartupDialogs", "/DisableStartupMessages"]);
        if (!string.IsNullOrEmpty(_user))
            args.AddRange(["/N", $"\"{_user}\""]);
        if (!string.IsNullOrEmpty(_password))
            args.AddRange(["/P", $"\"{_password}\""]);
        return args;
    }

    private static (bool Ok, string Log) Run(string exe, List<string> args, string? user, string? password, int timeoutSec)
    {
        var logFile = Path.Combine(Path.GetTempPath(), "CodeGuard.Obfuscator", "designer-" + Guid.NewGuid().ToString("N") + ".log");
        Directory.CreateDirectory(Path.GetDirectoryName(logFile)!);
        var fullArgs = string.Join(' ', args) + $" /Out \"{logFile}\"";

        var info = new ProcessStartInfo(exe) { Arguments = fullArgs, UseShellExecute = false, CreateNoWindow = true };
        using var process = Process.Start(info) ?? throw new InvalidOperationException("Не удалось запустить " + exe);
        if (!process.WaitForExit(timeoutSec * 1000))
        {
            try { process.Kill(true); } catch { /* уже завершился */ }
            return (false, $"Конфигуратор не завершился за {timeoutSec} с");
        }

        var log = File.Exists(logFile) ? SafeRead(logFile) : string.Empty;
        try { File.Delete(logFile); } catch { /* не критично */ }
        return (process.ExitCode == 0, $"код возврата {process.ExitCode}" + (log.Length > 0 ? "\n" + log : string.Empty));
    }

    private static string SafeRead(string path)
    {
        try { return File.ReadAllText(path).Trim(); }
        catch { return string.Empty; }
    }

    private static bool HasFiles(string dir) =>
        Directory.Exists(dir) && Directory.EnumerateFileSystemEntries(dir).Any();

    private static string ResolvePlatform(string? platform)
    {
        if (!string.IsNullOrEmpty(platform))
        {
            if (Directory.Exists(platform))
                return Path.Combine(platform, "1cv8.exe");
            return platform;
        }

        var candidates = new List<string>();
        foreach (var root in new[] { @"C:\Program Files\1cv8", @"C:\Program Files (x86)\1cv8" })
            if (Directory.Exists(root))
                candidates.AddRange(Directory.GetDirectories(root)
                    .Select(d => Path.Combine(d, "bin", "1cv8.exe"))
                    .Where(File.Exists));

        // Самая свежая версия
        var best = candidates
            .OrderByDescending(p => Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(p))!), StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault();

        return best ?? throw new InvalidOperationException(
            "Не найден 1cv8.exe. Укажите путь параметром --platform (каталог bin или полный путь к 1cv8.exe).");
    }

    public void Dispose()
    {
        if (_tempInfoBase != null)
        {
            try { Directory.Delete(_tempInfoBase, recursive: true); } catch { /* временная база */ }
        }
    }
}
