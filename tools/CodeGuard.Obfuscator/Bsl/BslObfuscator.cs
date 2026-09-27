using System.Text;

namespace CodeGuard.Obfuscator.Bsl;

public sealed class ObfuscationException(string message) : Exception(message);

/// <summary>
/// Обфускатор модуля 1С (BSL). Переименовывает объявленные имена (локальные всегда, приватные — по флагу),
/// срезает комментарии, отступы и области. Никогда не трогает:
///   — экспортные методы (публичный контракт модуля),
///   — обращения к членам после точки (Объект.Свойство),
///   — строковые/числовые литералы, даты, директивы компиляции и инструкции препроцессора,
///   — встроенные и любые не объявленные в модуле имена (переименовываются только объявленные).
/// После работы проверяет, что структура кода и все литералы сохранены.
/// </summary>
public static class BslObfuscator
{
    // Ключевые слова, после которых начинается новый оператор (для поиска неявных локальных «Имя = ...»).
    private static readonly HashSet<string> s_statementOpeners = new(StringComparer.OrdinalIgnoreCase)
    {
        "Тогда", "Then", "Иначе", "Else", "Цикл", "Do",
    };

    // Предопределённые обработчики, вызываемые платформой по имени (объектный модуль и типовые события форм).
    private static readonly HashSet<string> s_predefined = new(StringComparer.OrdinalIgnoreCase)
    {
        "ОбработкаПроверкиЗаполнения", "FillCheckProcessing", "ОбработкаЗаполнения", "FillProcessing",
        "ПередЗаписью", "BeforeWrite", "ПриЗаписи", "OnWrite", "ПередУдалением", "BeforeDelete",
        "ПриКопировании", "OnCopy", "ПриУстановкеНовогоКода", "SetNewCode", "ПриУстановкеНовогоНомера", "SetNewNumber",
        "ПриСозданииОбъекта", "OnObjectCreate",
        "ПриОткрытии", "OnOpen", "ПриЗакрытии", "OnClose", "ПередЗакрытием", "BeforeClose",
        "ПриСозданииНаСервере", "OnCreateAtServer", "ПередЗаписьюНаСервере", "BeforeWriteAtServer",
        "ОбработкаОповещения", "NotificationProcessing", "ПодключаемыйОбработчик", "AttachableHandler",
    };

    public static string Obfuscate(string source, ObfuscationOptions options, string? siblingXml, out ObfuscationStats stats)
    {
        stats = new ObfuscationStats { SizeBefore = source.Length };

        List<BslToken> tokens;
        try
        {
            tokens = BslLexer.Tokenize(source);
        }
        catch (BslLexException ex)
        {
            throw new ObfuscationException($"Не удалось разобрать модуль (позиция {ex.Position}): {ex.Message}");
        }

        if (!BslLexer.RoundTrips(source, tokens))
            throw new ObfuscationException("Внутренняя ошибка лексера: разбор не воспроизводит исходник");

        // Индексы «кодовых» лексем (без пробелов, комментариев, директив, препроцессора и меток)
        var code = new List<int>();
        for (var i = 0; i < tokens.Count; i++)
        {
            var kind = tokens[i].Kind;
            if (kind is BslTokenKind.Identifier or BslTokenKind.Number or BslTokenKind.String
                or BslTokenKind.Date or BslTokenKind.Operator)
                code.Add(i);
        }

        var methods = new List<MethodInfo>();
        var moduleVars = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase); // имя -> экспортная
        var executeFound = false;

        var p = 0;
        var firstMethodSeen = false;
        while (p < code.Count)
        {
            var token = tokens[code[p]];
            var keyword = token.Kind == BslTokenKind.Identifier ? BslKeywords.Classify(token.Text) : BslKeyword.None;

            if (keyword is BslKeyword.Execute or BslKeyword.Eval)
                executeFound = true;

            if (keyword is BslKeyword.Procedure or BslKeyword.Function)
            {
                firstMethodSeen = true;
                methods.Add(ParseMethod(tokens, code, ref p, moduleVars, ref executeFound));
            }
            else if (keyword == BslKeyword.Var && !firstMethodSeen)
            {
                ParseModuleVars(tokens, code, ref p, moduleVars);
            }
            else
            {
                p++;
            }
        }

        stats.Methods = methods.Count;
        stats.ExecuteFound = executeFound;

        // Множество занятых имён: все идентификаторы модуля + зарезервированные слова
        var used = new List<string>();
        foreach (var token in tokens)
            if (token.Kind == BslTokenKind.Identifier)
                used.Add(token.Text);
        var generator = new NameGenerator(used, options.Prefix);

        // Карты переименования
        if (options.RenameLocals)
        {
            foreach (var method in methods)
            {
                foreach (var local in method.Locals)
                    method.LocalMap[local] = generator.Next();
                stats.RenamedLocals += method.LocalMap.Count;
            }
        }

        var globalMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (options.RenamePrivates)
        {
            if (executeFound && !options.Force)
            {
                stats.PrivatesDisabledByExecute = true;
            }
            else
            {
                foreach (var method in methods)
                    if (!method.IsExport && IsRenamable(method.Name, options, siblingXml))
                        globalMap.TryAdd(method.Name, generator.Next());

                foreach (var (name, isExport) in moduleVars)
                    if (!isExport && IsRenamable(name, options, siblingXml))
                        globalMap.TryAdd(name, generator.Next());

                stats.RenamedPrivates = globalMap.Count;
            }
        }

        // Для быстрого определения, какому методу принадлежит лексема
        var owner = new int[tokens.Count];
        Array.Fill(owner, -1);
        for (var m = 0; m < methods.Count; m++)
            for (var i = methods[m].StartIndex; i <= methods[m].EndIndex && i < tokens.Count; i++)
                owner[i] = m;

        var result = Emit(tokens, methods, owner, globalMap, options);

        if (options.Verify)
            Verify(source, result);

        stats.SizeAfter = result.Length;
        return result;
    }

    // ------------------------------------------------------------------ разбор

    private static MethodInfo ParseMethod(List<BslToken> tokens, List<int> code, ref int p,
        Dictionary<string, bool> moduleVars, ref bool executeFound)
    {
        var method = new MethodInfo { StartIndex = code[p] };
        p++; // Процедура / Функция

        if (p < code.Count)
        {
            method.Name = tokens[code[p]].Text;
            p++; // имя метода
        }

        // Параметры в скобках
        if (p < code.Count && IsOperator(tokens[code[p]], "("))
        {
            p++; // (
            var depth = 1;
            var expectName = true;
            while (p < code.Count && depth > 0)
            {
                var token = tokens[code[p]];
                if (IsOperator(token, "("))
                {
                    depth++;
                    p++;
                }
                else if (IsOperator(token, ")"))
                {
                    depth--;
                    p++;
                }
                else if (depth == 1 && IsOperator(token, ","))
                {
                    expectName = true;
                    p++;
                }
                else if (depth == 1 && token.Kind == BslTokenKind.Identifier)
                {
                    if (BslKeywords.Classify(token.Text) == BslKeyword.ByVal)
                    {
                        p++; // Знач
                    }
                    else if (expectName)
                    {
                        method.Locals.Add(token.Text);
                        expectName = false;
                        p++;
                    }
                    else
                    {
                        p++; // значение по умолчанию (Истина/Ложь/Неопределено и т. п.)
                    }
                }
                else
                {
                    p++;
                }
            }
        }

        // Экспорт
        if (p < code.Count && tokens[code[p]].Kind == BslTokenKind.Identifier &&
            BslKeywords.Classify(tokens[code[p]].Text) == BslKeyword.Export)
        {
            method.IsExport = true;
            p++;
        }

        // Тело: локали (Перем, параметры циклов, неявные «Имя = ...»), до КонецПроцедуры/КонецФункции.
        var atStatementStart = true;
        while (p < code.Count)
        {
            var token = tokens[code[p]];

            // Неявная локальная: в начале оператора «Имя =», где Имя — не член, не переменная модуля.
            // Присваивание может создавать только локальную или переменную модуля (в глобальные писать нельзя),
            // а переменные модуля исключены — поэтому переименование такого имени безопасно.
            if (atStatementStart && token.Kind == BslTokenKind.Identifier &&
                BslKeywords.Classify(token.Text) == BslKeyword.None &&
                p + 1 < code.Count && IsOperator(tokens[code[p + 1]], "=") &&
                !moduleVars.ContainsKey(token.Text))
            {
                method.Locals.Add(token.Text);
            }

            if (token.Kind != BslTokenKind.Identifier)
            {
                atStatementStart = IsOperator(token, ";");
                p++;
                continue;
            }

            switch (BslKeywords.Classify(token.Text))
            {
                case BslKeyword.EndProcedure:
                case BslKeyword.EndFunction:
                    method.EndIndex = code[p];
                    p++;
                    return method;

                case BslKeyword.Var:
                    p++;
                    CollectVarNames(tokens, code, ref p, method.Locals);
                    atStatementStart = true;
                    break;

                case BslKeyword.For:
                    p++;
                    if (p < code.Count && tokens[code[p]].Kind == BslTokenKind.Identifier &&
                        BslKeywords.Classify(tokens[code[p]].Text) == BslKeyword.Each)
                        p++; // Каждого
                    if (p < code.Count && tokens[code[p]].Kind == BslTokenKind.Identifier)
                    {
                        method.Locals.Add(tokens[code[p]].Text);
                        p++;
                    }
                    atStatementStart = false;
                    break;

                case BslKeyword.Execute:
                case BslKeyword.Eval:
                    executeFound = true;
                    p++;
                    atStatementStart = false;
                    break;

                default:
                    atStatementStart = s_statementOpeners.Contains(token.Text);
                    p++;
                    break;
            }
        }

        method.EndIndex = tokens.Count - 1; // модуль без КонецПроцедуры — берём до конца
        return method;
    }

    private static void ParseModuleVars(List<BslToken> tokens, List<int> code, ref int p, Dictionary<string, bool> moduleVars)
    {
        p++; // Перем
        string? last = null;
        while (p < code.Count)
        {
            var token = tokens[code[p]];
            if (IsOperator(token, ";"))
            {
                p++;
                return;
            }

            if (IsOperator(token, ","))
            {
                p++;
                continue;
            }

            if (token.Kind == BslTokenKind.Identifier)
            {
                if (BslKeywords.Classify(token.Text) == BslKeyword.Export)
                {
                    if (last != null)
                        moduleVars[last] = true;
                }
                else
                {
                    moduleVars.TryAdd(token.Text, false);
                    last = token.Text;
                }
            }

            p++;
        }
    }

    private static void CollectVarNames(List<BslToken> tokens, List<int> code, ref int p, HashSet<string> target)
    {
        while (p < code.Count)
        {
            var token = tokens[code[p]];
            if (IsOperator(token, ";"))
            {
                p++;
                return;
            }

            if (token.Kind == BslTokenKind.Identifier && BslKeywords.Classify(token.Text) != BslKeyword.Export)
                target.Add(token.Text);

            p++;
        }
    }

    // ------------------------------------------------------------------- вывод

    private static string Emit(List<BslToken> tokens, List<MethodInfo> methods, int[] owner,
        Dictionary<string, string> globalMap, ObfuscationOptions options)
    {
        var sb = new StringBuilder(tokens.Count * 4);
        var lineHasContent = false;
        var pendingSpace = false;
        var prevCodeText = string.Empty;
        var prevCodeKind = (BslTokenKind?)null;
        var directiveVerbatim = 0;

        void AppendContent(string text)
        {
            if (options.StripLayout && pendingSpace && lineHasContent)
                sb.Append(' ');
            pendingSpace = false;
            sb.Append(text);
            if (text.Length > 0)
                lineHasContent = true;
        }

        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            switch (token.Kind)
            {
                case BslTokenKind.NewLine:
                    if (!options.StripLayout)
                    {
                        sb.Append(token.Text);
                    }
                    else if (lineHasContent)
                    {
                        sb.Append('\n');
                        lineHasContent = false;
                    }
                    pendingSpace = false;
                    continue;

                case BslTokenKind.Whitespace:
                    if (!options.StripLayout)
                        sb.Append(token.Text);
                    else if (lineHasContent)
                        pendingSpace = true;
                    continue;

                case BslTokenKind.Comment:
                    if (options.StripComments)
                    {
                        if (options.StripLayout && lineHasContent)
                            pendingSpace = true;
                    }
                    else
                    {
                        AppendContent(token.Text);
                    }
                    prevCodeText = string.Empty;
                    prevCodeKind = BslTokenKind.Comment;
                    continue;

                case BslTokenKind.Preprocessor:
                    if (options.StripRegions && IsRegionDirective(token.Text))
                    {
                        if (options.StripLayout && lineHasContent)
                            pendingSpace = true;
                    }
                    else
                    {
                        AppendContent(token.Text);
                    }
                    prevCodeText = token.Text;
                    prevCodeKind = BslTokenKind.Preprocessor;
                    continue;

                case BslTokenKind.Identifier:
                {
                    var text = token.Text;
                    if (directiveVerbatim == 0 && prevCodeText != ".")
                    {
                        var method = owner[i] >= 0 ? methods[owner[i]] : null;
                        if (method != null && method.LocalMap.TryGetValue(text, out var localNew))
                            text = localNew;
                        else if (globalMap.TryGetValue(text, out var globalNew) &&
                                 (method == null || !method.Locals.Contains(token.Text)))
                            text = globalNew;
                    }

                    AppendContent(text);
                    prevCodeText = token.Text;
                    prevCodeKind = BslTokenKind.Identifier;
                    continue;
                }

                case BslTokenKind.Operator:
                    if (IsOperator(token, "("))
                    {
                        if (directiveVerbatim > 0)
                            directiveVerbatim++;
                        else if (prevCodeKind == BslTokenKind.Directive)
                            directiveVerbatim = 1;
                    }
                    else if (IsOperator(token, ")") && directiveVerbatim > 0)
                    {
                        directiveVerbatim--;
                    }

                    AppendContent(token.Text);
                    prevCodeText = token.Text;
                    prevCodeKind = BslTokenKind.Operator;
                    continue;

                default: // Number, String, Date, Directive, Label
                    AppendContent(token.Text);
                    prevCodeText = token.Text;
                    prevCodeKind = token.Kind;
                    continue;
            }
        }

        return sb.ToString();
    }

    // --------------------------------------------------------------- проверки

    /// <summary>Гарантия безопасности: вывод лексируется, структура (число методов) и все литералы сохранены.</summary>
    private static void Verify(string source, string result)
    {
        List<BslToken> before, after;
        try
        {
            before = BslLexer.Tokenize(source);
            after = BslLexer.Tokenize(result);
        }
        catch (BslLexException ex)
        {
            throw new ObfuscationException("Обфусцированный модуль не лексируется — обфускация отменена: " + ex.Message);
        }

        var (structBefore, litBefore) = Summarize(before);
        var (structAfter, litAfter) = Summarize(after);

        foreach (var keyword in structBefore.Keys)
            if (structBefore[keyword] != structAfter.GetValueOrDefault(keyword))
                throw new ObfuscationException($"Изменилась структура кода ({keyword}) — обфускация отменена");

        if (!litBefore.SequenceEqual(litAfter))
            throw new ObfuscationException("Изменились строковые/числовые литералы — обфускация отменена");
    }

    private static (Dictionary<BslKeyword, int> Structure, List<string> Literals) Summarize(List<BslToken> tokens)
    {
        var structure = new Dictionary<BslKeyword, int>();
        var literals = new List<string>();
        foreach (var token in tokens)
        {
            if (token.Kind is BslTokenKind.String or BslTokenKind.Date or BslTokenKind.Number)
            {
                literals.Add(token.Text);
            }
            else if (token.Kind == BslTokenKind.Identifier)
            {
                var keyword = BslKeywords.Classify(token.Text);
                if (keyword is BslKeyword.Procedure or BslKeyword.Function or BslKeyword.EndProcedure
                    or BslKeyword.EndFunction or BslKeyword.Var)
                    structure[keyword] = structure.GetValueOrDefault(keyword) + 1;
            }
        }

        return (structure, literals);
    }

    // ----------------------------------------------------------------- прочее

    private static bool IsRenamable(string name, ObfuscationOptions options, string? siblingXml)
    {
        if (BslKeywords.IsReserved(name) || options.Keep.Contains(name) || s_predefined.Contains(name))
            return false;

        // Для модулей форм: имя, на которое ссылается Form.xml (обработчик события/команды), не трогаем
        if (siblingXml != null && ReferencedInXml(siblingXml, name))
            return false;

        return true;
    }

    private static bool ReferencedInXml(string xml, string name)
    {
        var index = 0;
        while ((index = xml.IndexOf(name, index, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            var before = index == 0 || !IsIdentPart(xml[index - 1]);
            var afterPos = index + name.Length;
            var after = afterPos >= xml.Length || !IsIdentPart(xml[afterPos]);
            if (before && after)
                return true;
            index = afterPos;
        }

        return false;
    }

    private static bool IsIdentPart(char c) => c == '_' || char.IsLetterOrDigit(c);

    private static bool IsRegionDirective(string text)
    {
        var span = text.AsSpan(1).TrimStart(); // без #
        foreach (var word in (ReadOnlySpan<string>)["Область", "Region", "КонецОбласти", "EndRegion"])
            if (span.StartsWith(word, StringComparison.OrdinalIgnoreCase) &&
                (span.Length == word.Length || !IsIdentPart(span[word.Length])))
                return true;
        return false;
    }

    private static bool IsOperator(BslToken token, string text) =>
        token.Kind == BslTokenKind.Operator && token.Text == text;

    private sealed class MethodInfo
    {
        public int StartIndex { get; set; }
        public int EndIndex { get; set; }
        public string Name { get; set; } = string.Empty;
        public bool IsExport { get; set; }
        public HashSet<string> Locals { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> LocalMap { get; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
