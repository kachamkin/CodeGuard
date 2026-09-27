using System.Runtime.InteropServices;

namespace CodeGuard.Native;

/// <summary>Типы значений tVariant (types.h, enum ENUMVAR).</summary>
public enum VarType : ushort
{
    Empty = 0,
    Null,
    I2,
    I4,
    R4,
    R8,
    Date,
    Tm,
    PStr,
    Interface,
    Error,
    Bool,
    Variant,
    I1,
    UI1,
    UI2,
    UI4,
    I8,
    UI8,
    Int,
    UInt,
    HResult,
    PWStr,
    Blob,
    ClsId,
    TypeMask = 0xfff,
}

/// <summary>struct tm из time.h.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct Tm
{
    public int Sec, Min, Hour, MDay, Mon, Year, WDay, YDay, IsDst;
}

/// <summary>
/// Точная копия tVariant из types.h для MSVC x64:
/// union (40 байт) + uint32 cbElements (смещение 40) + uint16 vt (смещение 44), итого 48 байт.
/// Раскладка проверена компилятором MSVC (sizeof/offsetof).
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 48)]
public unsafe struct TVariant
{
    [FieldOffset(0)] public sbyte I8Val;
    [FieldOffset(0)] public short ShortVal;
    [FieldOffset(0)] public int LVal;
    [FieldOffset(0)] public int IntVal;
    [FieldOffset(0)] public long LlVal;
    [FieldOffset(0)] public byte UI8Val;
    [FieldOffset(0)] public ushort UShortVal;
    [FieldOffset(0)] public uint ULVal;
    [FieldOffset(0)] public ulong ULlVal;
    [FieldOffset(0)] public int ErrCode;
    [FieldOffset(0)] public float FltVal;
    [FieldOffset(0)] public double DblVal;
    [FieldOffset(0)] public byte BVal;          // C++ bool = 1 байт
    [FieldOffset(0)] public double Date;
    [FieldOffset(0)] public TVariant* PVarVal;
    [FieldOffset(0)] public Tm TmVal;

    // struct str { char* pstrVal; uint32_t strLen; }
    [FieldOffset(0)] public byte* PStrVal;
    [FieldOffset(8)] public uint StrLen;

    // struct wstr { WCHAR_T* pwstrVal; uint32_t wstrLen; }
    [FieldOffset(0)] public char* PWStrVal;
    [FieldOffset(8)] public uint WStrLen;

    [FieldOffset(40)] public uint CbElements;
    [FieldOffset(44)] public ushort Vt;

    public VarType Type
    {
        readonly get => (VarType)(Vt & (ushort)VarType.TypeMask);
        set => Vt = (ushort)value;
    }

    public readonly bool IsEmpty => Type is VarType.Empty or VarType.Null;

    /// <summary>Аналог tVarInit().</summary>
    public void Clear() => this = default;
}
