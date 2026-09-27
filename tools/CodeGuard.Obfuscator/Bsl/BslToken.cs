namespace CodeGuard.Obfuscator.Bsl;

public enum BslTokenKind
{
    Whitespace,   // пробелы и табуляции
    NewLine,      // перевод строки
    Comment,      // // ... до конца строки
    Identifier,   // имя (буквы/цифры/_, кириллица и латиница), в т.ч. ключевые слова
    Number,       // 123, 12.5
    String,       // "..." с "" и многострочным продолжением через |
    Date,         // '00010101'
    Directive,    // &НаКлиенте, &AtServer
    Preprocessor, // #Если ... / #Область ... (вся строка без перевода)
    Label,         // ~МеткаПерехода
    Operator,     // ( ) [ ] . , ; = + - * / % < > <= >= <> ? : и одиночные символы
}

/// <summary>Лексема BSL. Text — точная подстрока исходника, поэтому конкатенация всех Text даёт исходный текст.</summary>
public readonly record struct BslToken(BslTokenKind Kind, string Text)
{
    public bool IsTrivia => Kind is BslTokenKind.Whitespace or BslTokenKind.NewLine or BslTokenKind.Comment;

    public override string ToString() => $"{Kind}: {Text}";
}

/// <summary>Структурные ключевые слова BSL (русские и английские). Регистр не важен.</summary>
public enum BslKeyword
{
    None,
    Procedure,
    Function,
    EndProcedure,
    EndFunction,
    Var,
    Export,
    ByVal,
    For,
    Each,
    Execute,
    Eval,
}

public static class BslKeywords
{
    private static readonly Dictionary<string, BslKeyword> s_map = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Процедура"] = BslKeyword.Procedure, ["Procedure"] = BslKeyword.Procedure,
        ["Функция"] = BslKeyword.Function, ["Function"] = BslKeyword.Function,
        ["КонецПроцедуры"] = BslKeyword.EndProcedure, ["EndProcedure"] = BslKeyword.EndProcedure,
        ["КонецФункции"] = BslKeyword.EndFunction, ["EndFunction"] = BslKeyword.EndFunction,
        ["Перем"] = BslKeyword.Var, ["Var"] = BslKeyword.Var,
        ["Экспорт"] = BslKeyword.Export, ["Export"] = BslKeyword.Export,
        ["Знач"] = BslKeyword.ByVal, ["Val"] = BslKeyword.ByVal,
        ["Для"] = BslKeyword.For, ["For"] = BslKeyword.For,
        ["Каждого"] = BslKeyword.Each, ["Each"] = BslKeyword.Each,
        ["Выполнить"] = BslKeyword.Execute, ["Execute"] = BslKeyword.Execute,
        ["Вычислить"] = BslKeyword.Eval, ["Eval"] = BslKeyword.Eval,
    };

    /// <summary>Все зарезервированные слова и литералы — их нельзя переименовывать даже при совпадении имён.</summary>
    private static readonly HashSet<string> s_reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "Процедура", "Procedure", "Функция", "Function", "КонецПроцедуры", "EndProcedure",
        "КонецФункции", "EndFunction", "Перем", "Var", "Экспорт", "Export", "Знач", "Val",
        "Если", "If", "Тогда", "Then", "ИначеЕсли", "ElsIf", "Иначе", "Else", "КонецЕсли", "EndIf",
        "Для", "For", "Каждого", "Each", "Из", "In", "По", "To", "Пока", "While", "Цикл", "Do",
        "КонецЦикла", "EndDo", "Прервать", "Break", "Продолжить", "Continue",
        "Попытка", "Try", "Исключение", "Except", "КонецПопытки", "EndTry", "ВызватьИсключение", "Raise",
        "Возврат", "Return", "Перейти", "Goto", "Новый", "New",
        "И", "And", "Или", "Or", "Не", "Not",
        "Выполнить", "Execute", "Вычислить", "Eval",
        "Истина", "True", "Ложь", "False", "Неопределено", "Undefined", "NULL",
        "ЭтотОбъект", "ThisObject", "ThisForm",
    };

    public static BslKeyword Classify(string text) =>
        s_map.TryGetValue(text, out var keyword) ? keyword : BslKeyword.None;

    public static bool IsReserved(string text) => s_reserved.Contains(text);
}
