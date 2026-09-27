namespace CodeGuard.Setup;

/// <summary>
/// Параметры вида --имя значение (у каждого параметра есть значение, возможно пустое — так удобнее для MSI:
/// "--bind-any 1" или "--bind-any """). Значение берётся всегда, даже если начинается с "--" (пароль).
/// </summary>
internal sealed class Options
{
    private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);

    public static Options Parse(ReadOnlySpan<string> args)
    {
        var options = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
                throw new ArgumentException("Неверный параметр: " + args[i]);
            if (i + 1 >= args.Length)
                throw new ArgumentException("Нет значения для " + args[i]);

            options._values[args[i][2..]] = args[++i];
        }

        return options;
    }

    public string? Get(string name) =>
        _values.TryGetValue(name, out var value) && value.Trim().Length > 0 ? value.Trim() : null;

    public string Require(string name) =>
        Get(name) ?? throw new ArgumentException("Не указан обязательный параметр --" + name);

    public bool Flag(string name) =>
        Get(name) is { } value && (value == "true" || value == "1" || value.Equals("yes", StringComparison.OrdinalIgnoreCase));

    /// <summary>Пароль: пустая строка допустима (в отличие от Get, который пустое считает отсутствием).</summary>
    public string Raw(string name) => _values.TryGetValue(name, out var value) ? value : string.Empty;
}
