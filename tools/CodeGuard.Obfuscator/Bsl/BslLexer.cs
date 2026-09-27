namespace CodeGuard.Obfuscator.Bsl;

public sealed class BslLexException(string message, int position) : Exception(message)
{
    public int Position { get; } = position;
}

/// <summary>
/// Лексер BSL. Разбивает исходный текст на лексемы, сохраняя точный текст каждой, включая пробелы и переводы
/// строк. Инвариант: конкатенация Text всех лексем равна исходной строке (проверяется в тестах).
/// Корректно разбирает многострочные строки с продолжением через |, даты в апострофах, комментарии,
/// директивы компиляции (&amp;...), инструкции препроцессора (#...) и метки (~...).
/// </summary>
public static class BslLexer
{
    public static List<BslToken> Tokenize(string source)
    {
        var tokens = new List<BslToken>();
        var i = 0;
        var n = source.Length;

        while (i < n)
        {
            var c = source[i];

            if (c == '\r' || c == '\n')
            {
                var start = i;
                if (c == '\r' && i + 1 < n && source[i + 1] == '\n')
                    i += 2;
                else
                    i++;
                tokens.Add(new BslToken(BslTokenKind.NewLine, source[start..i]));
            }
            else if (c == ' ' || c == '\t')
            {
                var start = i;
                while (i < n && (source[i] == ' ' || source[i] == '\t'))
                    i++;
                tokens.Add(new BslToken(BslTokenKind.Whitespace, source[start..i]));
            }
            else if (c == '/' && i + 1 < n && source[i + 1] == '/')
            {
                var start = i;
                while (i < n && source[i] != '\r' && source[i] != '\n')
                    i++;
                tokens.Add(new BslToken(BslTokenKind.Comment, source[start..i]));
            }
            else if (c == '"')
            {
                i = ReadString(source, i, tokens);
            }
            else if (c == '\'')
            {
                var start = i;
                i++;
                while (i < n && source[i] != '\'' && source[i] != '\r' && source[i] != '\n')
                    i++;
                if (i >= n || source[i] != '\'')
                    throw new BslLexException("Незакрытый литерал даты", start);
                i++;
                tokens.Add(new BslToken(BslTokenKind.Date, source[start..i]));
            }
            else if (c == '#')
            {
                var start = i;
                while (i < n && source[i] != '\r' && source[i] != '\n')
                    i++;
                tokens.Add(new BslToken(BslTokenKind.Preprocessor, source[start..i]));
            }
            else if (c == '&')
            {
                var start = i;
                i++;
                while (i < n && IsIdentChar(source[i]))
                    i++;
                tokens.Add(new BslToken(BslTokenKind.Directive, source[start..i]));
            }
            else if (c == '~')
            {
                var start = i;
                i++;
                while (i < n && IsIdentChar(source[i]))
                    i++;
                tokens.Add(new BslToken(BslTokenKind.Label, source[start..i]));
            }
            else if (char.IsDigit(c))
            {
                var start = i;
                while (i < n && char.IsDigit(source[i]))
                    i++;
                if (i + 1 < n && source[i] == '.' && char.IsDigit(source[i + 1]))
                {
                    i++;
                    while (i < n && char.IsDigit(source[i]))
                        i++;
                }
                tokens.Add(new BslToken(BslTokenKind.Number, source[start..i]));
            }
            else if (IsIdentStart(c))
            {
                var start = i;
                while (i < n && IsIdentChar(source[i]))
                    i++;
                tokens.Add(new BslToken(BslTokenKind.Identifier, source[start..i]));
            }
            else
            {
                // Операторы: двухсимвольные <= >= <>, иначе одиночный символ (в т.ч. ( ) . , ; = + - * / % и пр.)
                if (i + 1 < n && (source[i..(i + 2)] is "<=" or ">=" or "<>"))
                {
                    tokens.Add(new BslToken(BslTokenKind.Operator, source[i..(i + 2)]));
                    i += 2;
                }
                else
                {
                    tokens.Add(new BslToken(BslTokenKind.Operator, source[i..(i + 1)]));
                    i++;
                }
            }
        }

        return tokens;
    }

    /// <summary>Проверка инварианта: склейка всех лексем совпадает с исходником.</summary>
    public static bool RoundTrips(string source, List<BslToken> tokens)
    {
        var total = 0;
        foreach (var token in tokens)
            total += token.Text.Length;
        if (total != source.Length)
            return false;

        var pos = 0;
        foreach (var token in tokens)
        {
            if (!source.AsSpan(pos, token.Text.Length).SequenceEqual(token.Text))
                return false;
            pos += token.Text.Length;
        }

        return true;
    }

    private static int ReadString(string source, int start, List<BslToken> tokens)
    {
        var n = source.Length;
        var i = start + 1; // пропускаем открывающую "
        while (true)
        {
            if (i >= n)
                throw new BslLexException("Незакрытая строка", start);

            var c = source[i];
            if (c == '"')
            {
                if (i + 1 < n && source[i + 1] == '"')
                {
                    i += 2; // экранированная кавычка ""
                    continue;
                }

                i++; // закрывающая кавычка
                break;
            }

            if (c == '\r' || c == '\n')
            {
                // Многострочная строка: следующая непустая строка обязана начинаться с | (после пробелов)
                if (c == '\r' && i + 1 < n && source[i + 1] == '\n')
                    i += 2;
                else
                    i++;

                while (i < n && (source[i] == ' ' || source[i] == '\t'))
                    i++;

                if (i >= n || source[i] != '|')
                    throw new BslLexException("Продолжение многострочной строки должно начинаться с '|'", start);

                i++; // символ продолжения |
                continue;
            }

            i++;
        }

        tokens.Add(new BslToken(BslTokenKind.String, source[start..i]));
        return i;
    }

    private static bool IsIdentStart(char c) => c == '_' || char.IsLetter(c);

    private static bool IsIdentChar(char c) => c == '_' || char.IsLetterOrDigit(c);
}
