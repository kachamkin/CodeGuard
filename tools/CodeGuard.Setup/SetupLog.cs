using System.Text;

namespace CodeGuard.Setup;

/// <summary>
/// Журнал помощника: stdout (попадает в журнал MSI) и файл %ProgramData%\CodeGuard\setup.log —
/// вне каталога установки, чтобы пережить откат неудачной установки.
/// </summary>
internal sealed class SetupLog : IDisposable
{
    private readonly StreamWriter? _file;

    public static string FilePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CodeGuard", "setup.log");

    public SetupLog()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            _file = new StreamWriter(FilePath, append: true, new UTF8Encoding(false)) { AutoFlush = true };
        }
        catch
        {
            // журнал в файл необязателен
        }
    }

    public void Info(string message)
    {
        var line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + message;
        Console.WriteLine(line);
        _file?.WriteLine(line);
    }

    public int Fail(string message)
    {
        Info("ОШИБКА: " + message);
        Console.Error.WriteLine(message);
        return 1;
    }

    public void Dispose() => _file?.Dispose();
}
