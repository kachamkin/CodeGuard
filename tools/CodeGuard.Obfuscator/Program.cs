using System.Text;
using CodeGuard.Obfuscator.Bsl;
using CodeGuard.Obfuscator.Epf;

namespace CodeGuard.Obfuscator;

/// <summary>
/// Обфускатор кода 1С (BSL).
///
///   file --in Module.bsl [--out Module.obf.bsl] [опции]
///   dir  --in srcDir [--out dstDir] [опции]
///   epf  --in Обработка.epf [--out Защита.epf] [--ib &lt;база&gt; | --server srv/ref] [--platform &lt;путь&gt;] [опции]
///
/// Опции: --rename-privates, --no-rename-locals, --keep-comments, --keep-layout, --keep-regions,
///        --keep Имя1,Имя2, --prefix _, --force, --quiet
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        try
        {
            if (args.Length == 0)
                return Usage();

            var options = ParseArgs(args.AsSpan(1), out var obf, out var quiet);
            return args[0].ToLowerInvariant() switch
            {
                "file" => RunFile(options, obf, quiet),
                "dir" => RunDir(options, obf, quiet),
                "epf" => RunEpf(options, obf, quiet),
                _ => Usage(),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Ошибка: " + ex.Message);
            return 1;
        }
    }

    private static int RunFile(Options options, ObfuscationOptions obf, bool quiet)
    {
        var input = options.Require("in");
        var output = options.Get("out") ?? input;
        var source = File.ReadAllText(input);

        var result = BslObfuscator.Obfuscate(source, obf, null, out var stats);
        WriteBsl(output, result);
        Report(Path.GetFileName(input), stats, quiet);
        return 0;
    }

    private static int RunDir(Options options, ObfuscationOptions obf, bool quiet)
    {
        var input = options.Require("in");
        var output = options.Get("out") ?? input;
        var processed = ObfuscateTree(input, output, obf, quiet);
        Console.WriteLine($"Обработано модулей: {processed}");
        return 0;
    }

    private static int RunEpf(Options options, ObfuscationOptions obf, bool quiet)
    {
        var input = options.Require("in");
        var output = options.Get("out") ?? input;

        using var designer = DesignerRunner.Create(
            options.Get("platform"), options.Get("ib"), options.Get("server"),
            options.Get("user"), options.Get("password"));

        if (designer.UsesTemporaryInfoBase)
            Console.WriteLine("Внимание: используется временная пустая база. Если у обработки есть реквизиты " +
                "ссылочных типов, укажите свою базу через --ib или --server, иначе такие типы будут потеряны.");

        var work = Path.Combine(Path.GetTempPath(), "CodeGuard.Obfuscator", "work-" + Guid.NewGuid().ToString("N"));
        var dumpDir = Path.Combine(work, "src");
        try
        {
            Console.WriteLine($"Разбор {Path.GetFileName(input)}...");
            designer.Dump(input, dumpDir);

            var processed = ObfuscateTree(dumpDir, dumpDir, obf, quiet);
            Console.WriteLine($"Обфусцировано модулей: {processed}");

            Console.WriteLine($"Сборка {Path.GetFileName(output)}...");
            designer.Build(DesignerRunner.FindRootXml(dumpDir), output);
            Console.WriteLine("Готово: " + Path.GetFullPath(output));
            return 0;
        }
        finally
        {
            try { Directory.Delete(work, recursive: true); } catch { /* временный каталог */ }
        }
    }

    /// <summary>Обфусцирует все .bsl в дереве; для модулей форм передаёт XML формы, чтобы сохранить обработчики.</summary>
    private static int ObfuscateTree(string inputDir, string outputDir, ObfuscationOptions obf, bool quiet)
    {
        var processed = 0;
        foreach (var bsl in Directory.EnumerateFiles(inputDir, "*.bsl", SearchOption.AllDirectories))
        {
            var source = File.ReadAllText(bsl);
            var siblingXml = obf.RenamePrivates ? CollectXml(Path.GetDirectoryName(bsl)!, inputDir) : null;

            string result;
            try
            {
                result = BslObfuscator.Obfuscate(source, obf, siblingXml, out var stats);
                if (!quiet)
                    Report(Path.GetRelativePath(inputDir, bsl), stats, quiet);
            }
            catch (ObfuscationException ex)
            {
                Console.Error.WriteLine($"  ПРОПУЩЕН {Path.GetRelativePath(inputDir, bsl)}: {ex.Message}");
                result = source; // модуль оставляем как есть, чтобы не сломать обработку
            }

            var target = Path.Combine(outputDir, Path.GetRelativePath(inputDir, bsl));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            WriteBsl(target, result);
            processed++;
        }

        return processed;
    }

    /// <summary>Содержимое XML-файлов от каталога модуля вверх до корня дерева (ссылки на обработчики форм).</summary>
    private static string CollectXml(string startDir, string rootDir)
    {
        var sb = new StringBuilder();
        var dir = new DirectoryInfo(startDir);
        var root = Path.GetFullPath(rootDir);
        while (dir != null)
        {
            foreach (var xml in dir.GetFiles("*.xml"))
                sb.Append(File.ReadAllText(xml.FullName)).Append('\n');
            if (string.Equals(dir.FullName, root, StringComparison.OrdinalIgnoreCase))
                break;
            dir = dir.Parent;
        }

        return sb.ToString();
    }

    private static void WriteBsl(string path, string content) =>
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

    private static void Report(string name, ObfuscationStats stats, bool quiet)
    {
        if (quiet)
            return;

        var reduction = stats.SizeBefore == 0 ? 0 : 100 - 100.0 * stats.SizeAfter / stats.SizeBefore;
        Console.WriteLine($"  {name}: методов {stats.Methods}, локальных имён {stats.RenamedLocals}, " +
            $"приватных {stats.RenamedPrivates}, размер {stats.SizeBefore}->{stats.SizeAfter} ({reduction:0}% меньше)");
        if (stats.PrivatesDisabledByExecute)
            Console.WriteLine("    приватные имена НЕ переименованы: найден Выполнить/Вычислить (снять флагом --force)");
    }

    private static Options ParseArgs(ReadOnlySpan<string> args, out ObfuscationOptions obf, out bool quiet)
    {
        var options = new Options();
        obf = new ObfuscationOptions();
        quiet = false;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "--rename-privates": obf.RenamePrivates = true; break;
                case "--no-rename-locals": obf.RenameLocals = false; break;
                case "--keep-comments": obf.StripComments = false; break;
                case "--keep-layout": obf.StripLayout = false; break;
                case "--keep-regions": obf.StripRegions = false; break;
                case "--force": obf.Force = true; break;
                case "--quiet": quiet = true; break;
                case "--keep":
                    foreach (var name in Next(args, ref i, arg).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        obf.Keep.Add(name);
                    break;
                case "--prefix": obf.Prefix = Next(args, ref i, arg); break;
                default:
                    if (!arg.StartsWith("--", StringComparison.Ordinal))
                        throw new ArgumentException("Неизвестный параметр: " + arg);
                    options.Add(arg[2..].ToLowerInvariant(), Next(args, ref i, arg));
                    break;
            }
        }

        return options;
    }

    private static string Next(ReadOnlySpan<string> args, ref int i, string arg)
    {
        if (i + 1 >= args.Length)
            throw new ArgumentException("Не указано значение для " + arg);
        return args[++i];
    }

    private static int Usage()
    {
        Console.WriteLine("""
            CodeGuard.Obfuscator — обфускатор кода 1С (BSL)

              file --in <Module.bsl> [--out <файл>] [опции]
              dir  --in <каталог> [--out <каталог>] [опции]
              epf  --in <Обработка.epf> [--out <файл>] [--ib <база> | --server <srv/ref>] [--platform <путь>] [опции]

            Опции:
              --rename-privates   переименовывать приватные методы и переменные модуля (по умолчанию нет)
              --no-rename-locals  не переименовывать локальные переменные
              --keep-comments     сохранить комментарии
              --keep-layout       сохранить отступы и пустые строки
              --keep-regions      сохранить #Область / #КонецОбласти
              --keep A,B          не переименовывать имена A, B
              --prefix <p>        префикс генерируемых имён (по умолчанию _)
              --force             переименовывать приватные даже при наличии Выполнить/Вычислить
              --quiet             без подробного отчёта
            """);
        return 2;
    }

    private sealed class Options
    {
        private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);

        public void Add(string key, string value) => _values[key] = value;

        public string? Get(string key) => _values.GetValueOrDefault(key);

        public string Require(string key) => Get(key) ?? throw new ArgumentException("Не указан обязательный параметр --" + key);
    }
}
