namespace CodeGuard.Obfuscator.Bsl;

/// <summary>Настройки обфускации BSL.</summary>
public sealed class ObfuscationOptions
{
    /// <summary>Срезать комментарии (по умолчанию да).</summary>
    public bool StripComments { get; set; } = true;

    /// <summary>Убрать отступы, пустые строки и лишние пробелы (по умолчанию да).</summary>
    public bool StripLayout { get; set; } = true;

    /// <summary>Удалить директивы областей #Область / #КонецОбласти (по умолчанию да). #Если и прочие сохраняются.</summary>
    public bool StripRegions { get; set; } = true;

    /// <summary>Переименовывать локальные переменные, параметры и переменные циклов (по умолчанию да).</summary>
    public bool RenameLocals { get; set; } = true;

    /// <summary>Переименовывать приватные (не экспортные) методы и переменные модуля (по умолчанию нет — рискованно).</summary>
    public bool RenamePrivates { get; set; }

    /// <summary>Переименовывать приватные имена даже при наличии Выполнить/Вычислить (иначе они сохраняются).</summary>
    public bool Force { get; set; }

    /// <summary>Префикс сгенерированных имён.</summary>
    public string Prefix { get; set; } = "_";

    /// <summary>Имена, которые нельзя переименовывать (регистр не важен): обработчики, вызываемые по имени, и т. п.</summary>
    public HashSet<string> Keep { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Проверять инвариант «структура кода не изменилась» после обфускации (по умолчанию да).</summary>
    public bool Verify { get; set; } = true;
}

/// <summary>Что сделала обфускация — для отчёта.</summary>
public sealed class ObfuscationStats
{
    public int Methods { get; set; }
    public int RenamedLocals { get; set; }
    public int RenamedPrivates { get; set; }
    public int SizeBefore { get; set; }
    public int SizeAfter { get; set; }
    public bool ExecuteFound { get; set; }
    public bool PrivatesDisabledByExecute { get; set; }
}

/// <summary>Генератор коротких уникальных имён, не сталкивающихся с уже занятыми (регистр не важен).</summary>
public sealed class NameGenerator
{
    private readonly HashSet<string> _used;
    private readonly string _prefix;
    private int _counter;

    public NameGenerator(IEnumerable<string> reserved, string prefix)
    {
        _used = new HashSet<string>(reserved, StringComparer.OrdinalIgnoreCase);
        _prefix = prefix;
    }

    public string Next()
    {
        while (true)
        {
            var candidate = _prefix + _counter.ToString(System.Globalization.CultureInfo.InvariantCulture);
            _counter++;
            if (_used.Add(candidate))
                return candidate;
        }
    }
}
