namespace CodeGuard.Native;

/// <summary>Описание метода компоненты. Defaults: значение по умолчанию для параметра (null — обязателен).</summary>
public sealed record MethodDef(string Name, string Alias, int ParamCount, bool HasRetVal, object?[]? Defaults = null);

/// <summary>Описание свойства компоненты.</summary>
public sealed record PropDef(string Name, string Alias, bool Readable = true, bool Writable = false);

/// <summary>
/// Базовый класс объекта внешней компоненты. Наследник описывает методы/свойства декларативно,
/// а ComponentHost подставляет ему vtable, совместимую с IComponentBase (ComponentBase.h).
/// </summary>
public abstract class AddInObject
{
    public Platform Platform { get; } = new();

    /// <summary>Имя расширения языка (RegisterExtensionAs).</summary>
    public abstract string ExtensionName { get; }

    public abstract PropDef[] Props { get; }

    public abstract MethodDef[] Methods { get; }

    /// <summary>Вызывается из Init после того, как платформа передала соединение. false — объект не будет создан.</summary>
    public virtual bool OnInit() => true;

    public virtual void OnDone() { }

    public virtual void OnSetLocale(string locale) { }

    public abstract bool GetProp(int index, ref TVariant value);

    public abstract bool SetProp(int index, ref TVariant value);

    /// <summary>Вызов метода. Для процедур ret — временная переменная.</summary>
    public abstract bool Call(int index, ref TVariant ret, Span<TVariant> args);

    public int FindProp(string name)
    {
        var props = Props;
        for (var i = 0; i < props.Length; i++)
        {
            if (Matches(props[i].Name, props[i].Alias, name))
                return i;
        }

        return -1;
    }

    public int FindMethod(string name)
    {
        var methods = Methods;
        for (var i = 0; i < methods.Length; i++)
        {
            if (Matches(methods[i].Name, methods[i].Alias, name))
                return i;
        }

        return -1;
    }

    private static bool Matches(string name, string alias, string requested) =>
        string.Equals(name, requested, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(alias, requested, StringComparison.OrdinalIgnoreCase);

    /// <summary>Сообщить платформе об ошибке (в 1С поднимется исключение с этим текстом) и вернуть false.</summary>
    protected bool Fail(string description)
    {
        Platform.AddError(AddInError.Fail, ExtensionName, description);
        return false;
    }
}
