using System.Globalization;
using System.Text;

namespace CodeGuard.Native;

/// <summary>Коды ошибок AddError (types.h).</summary>
public static class AddInError
{
    public const ushort None = 1000;
    public const ushort Ordinary = 1001;
    public const ushort Attention = 1002;
    public const ushort Important = 1003;
    public const ushort VeryImportant = 1004;
    public const ushort Info = 1005;
    public const ushort Fail = 1006;
    public const ushort MsgBoxAttention = 1007;
    public const ushort MsgBoxInfo = 1008;
    public const ushort MsgBoxFail = 1009;
}

/// <summary>
/// Обёртка над указателями платформы: IAddInDefBase (Init) и IMemoryManager (setMemManager).
/// Вызовы идут напрямую через таблицы виртуальных функций MSVC.
/// </summary>
public sealed unsafe class Platform
{
    private void* _connection;
    private void* _memory;

    public bool HasConnection => _connection != null;

    public bool HasMemoryManager => _memory != null;

    internal void SetConnection(void* connection) => _connection = connection;

    internal void SetMemoryManager(void* memory) => _memory = memory;

    // ---- IMemoryManager -------------------------------------------------
    // vtable: [0] ~IMemoryManager, [1] AllocMemory(void**, unsigned long), [2] FreeMemory(void**)

    public void* Alloc(nuint bytes)
    {
        if (_memory == null)
            return null;

        var vtable = *(void***)_memory;
        var alloc = (delegate* unmanaged[Stdcall]<void*, void**, uint, byte>)vtable[1];
        void* result = null;
        return alloc(_memory, &result, checked((uint)bytes)) != 0 ? result : null;
    }

    public void Free(void* block)
    {
        if (_memory == null || block == null)
            return;

        var vtable = *(void***)_memory;
        var free = (delegate* unmanaged[Stdcall]<void*, void**, void>)vtable[2];
        free(_memory, &block);
    }

    /// <summary>Строка в памяти платформы (WCHAR_T* с завершающим нулём); платформа освобождает её сама.</summary>
    public char* AllocString(string value)
    {
        var buffer = (char*)Alloc((nuint)(value.Length + 1) * sizeof(char));
        if (buffer == null)
            return null;

        value.AsSpan().CopyTo(new Span<char>(buffer, value.Length));
        buffer[value.Length] = (char)0;
        return buffer;
    }

    // ---- IAddInDefBase ---------------------------------------------------
    // vtable: [0] dtor, [1] AddError(unsigned short, const WCHAR_T*, const WCHAR_T*, long), [2] Read, [3] Write,
    //         [4] RegisterProfileAs, [5] SetEventBufferDepth, [6] GetEventBufferDepth, [7] ExternalEvent,
    //         [8] CleanEventBuffer, [9] SetStatusLine, [10] ResetStatusLine, [11] GetInterface (IAddInDefBaseEx)

    public bool AddError(ushort code, string source, string description, int scode = -1)
    {
        if (_connection == null)
            return false;

        var vtable = *(void***)_connection;
        var addError = (delegate* unmanaged[Stdcall]<void*, ushort, char*, char*, int, byte>)vtable[1];
        fixed (char* pSource = source)
        fixed (char* pDescription = description)
        {
            return addError(_connection, code, pSource, pDescription, scode) != 0;
        }
    }

    public bool ExternalEvent(string source, string message, string data)
    {
        if (_connection == null)
            return false;

        var vtable = *(void***)_connection;
        var externalEvent = (delegate* unmanaged[Stdcall]<void*, char*, char*, char*, byte>)vtable[7];
        fixed (char* pSource = source)
        fixed (char* pMessage = message)
        fixed (char* pData = data)
        {
            return externalEvent(_connection, pSource, pMessage, pData) != 0;
        }
    }

    public bool SetStatusLine(string text)
    {
        if (_connection == null)
            return false;

        var vtable = *(void***)_connection;
        var setStatusLine = (delegate* unmanaged[Stdcall]<void*, char*, byte>)vtable[9];
        fixed (char* pText = text)
        {
            return setStatusLine(_connection, pText) != 0;
        }
    }

    // ---- Заполнение tVariant значениями для платформы ----------------------

    public static void SetBool(ref TVariant v, bool value)
    {
        v.Clear();
        v.BVal = value ? (byte)1 : (byte)0;
        v.Type = VarType.Bool;
    }

    public static void SetInt(ref TVariant v, int value)
    {
        v.Clear();
        v.LVal = value;
        v.Type = VarType.I4;
    }

    public static void SetDouble(ref TVariant v, double value)
    {
        v.Clear();
        v.DblVal = value;
        v.Type = VarType.R8;
    }

    /// <summary>Дата для 1С (VTYPE_TM, struct tm).</summary>
    public static void SetDate(ref TVariant v, DateTime value)
    {
        v.Clear();
        v.TmVal = new Tm
        {
            Year = value.Year - 1900,
            Mon = value.Month - 1,
            MDay = value.Day,
            Hour = value.Hour,
            Min = value.Minute,
            Sec = value.Second,
            WDay = (int)value.DayOfWeek,
            YDay = value.DayOfYear - 1,
        };
        v.Type = VarType.Tm;
    }

    /// <summary>Неопределено для 1С (VTYPE_EMPTY).</summary>
    public static void SetEmpty(ref TVariant v) => v.Clear();

    public bool SetString(ref TVariant v, string value)
    {
        var buffer = AllocString(value);
        if (buffer == null)
            return false;

        v.Clear();
        v.PWStrVal = buffer;
        v.WStrLen = (uint)value.Length;
        v.Type = VarType.PWStr;
        return true;
    }

    /// <summary>Двоичные данные для 1С (VTYPE_BLOB, в 1С приходит как ДвоичныеДанные).</summary>
    public bool SetBlob(ref TVariant v, ReadOnlySpan<byte> data)
    {
        var buffer = (byte*)Alloc((nuint)Math.Max(data.Length, 1));
        if (buffer == null)
            return false;

        data.CopyTo(new Span<byte>(buffer, data.Length));
        v.Clear();
        v.PStrVal = buffer;
        v.StrLen = (uint)data.Length;
        v.Type = VarType.Blob;
        return true;
    }

    // ---- Чтение значений, переданных платформой ----------------------------

    public static string GetString(in TVariant v)
    {
        switch (v.Type)
        {
            case VarType.PWStr:
                return v.PWStrVal == null ? string.Empty : new string(v.PWStrVal, 0, (int)v.WStrLen);
            case VarType.PStr:
                return v.PStrVal == null ? string.Empty : Encoding.UTF8.GetString(v.PStrVal, (int)v.StrLen);
            case VarType.Bool:
                return v.BVal != 0 ? "true" : "false";
            case VarType.Empty:
            case VarType.Null:
                return string.Empty;
            default:
                return TryGetDouble(v, out var number)
                    ? number.ToString(CultureInfo.InvariantCulture)
                    : string.Empty;
        }
    }

    public static byte[] GetBlob(in TVariant v)
    {
        if (v.Type != VarType.Blob || v.PStrVal == null)
            return Array.Empty<byte>();

        return new ReadOnlySpan<byte>(v.PStrVal, (int)v.StrLen).ToArray();
    }

    public static bool TryGetDouble(in TVariant v, out double value)
    {
        switch (v.Type)
        {
            case VarType.I1: value = v.I8Val; return true;
            case VarType.UI1: value = v.UI8Val; return true;
            case VarType.I2: value = v.ShortVal; return true;
            case VarType.UI2: value = v.UShortVal; return true;
            case VarType.I4:
            case VarType.Int:
            case VarType.Error:
            case VarType.HResult: value = v.LVal; return true;
            case VarType.UI4:
            case VarType.UInt: value = v.ULVal; return true;
            case VarType.I8: value = v.LlVal; return true;
            case VarType.UI8: value = v.ULlVal; return true;
            case VarType.R4: value = v.FltVal; return true;
            case VarType.R8:
            case VarType.Date: value = v.DblVal; return true;
            case VarType.Bool: value = v.BVal != 0 ? 1 : 0; return true;
            case VarType.PWStr:
            case VarType.PStr:
                return double.TryParse(GetString(v), NumberStyles.Float, CultureInfo.InvariantCulture, out value);
            default:
                value = 0;
                return false;
        }
    }

    public static bool GetBool(in TVariant v) =>
        v.Type == VarType.Bool ? v.BVal != 0 : TryGetDouble(v, out var d) && d != 0;
}
