using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace CodeGuard.Native;

/// <summary>
/// Эмуляция C++-объекта IComponentBase (ComponentBase.h) для платформы 1С.
///
/// IComponentBase : IInitDoneBase, ILanguageExtenderBase, LocaleBase — в MSVC x64 объект состоит из трёх
/// указателей на vtable по смещениям 0, 8 и 16 (по одному на базовый класс). Платформа вызывает методы
/// через нужную vtable, передавая this, смещённый на начало соответствующего базового класса.
/// Здесь объект = [vptr0][vptr1][vptr2][GCHandle управляемого AddInObject], vtable заполнены
/// указателями на UnmanagedCallersOnly-функции. Слот 0 каждой vtable — виртуальный деструктор
/// (платформа его не вызывает: объект удаляется через DestroyObject).
/// </summary>
internal static unsafe class ComponentHost
{
    private const int LanguageOffset = 8;
    private const int LocaleOffset = 16;
    private const int HandleSlot = 3;
    private const int ObjectSize = 32;

    private const int ComponentVersion = 2000; // GetInfo: технология 2.0

    private static readonly void** s_initDoneVtable = BuildInitDoneVtable();
    private static readonly void** s_languageVtable = BuildLanguageVtable();
    private static readonly void** s_localeVtable = BuildLocaleVtable();

    public static void* Create(AddInObject component)
    {
        var block = (void**)NativeMemory.AllocZeroed(ObjectSize);
        block[0] = s_initDoneVtable;
        block[1] = s_languageVtable;
        block[2] = s_localeVtable;
        block[HandleSlot] = (void*)GCHandle.ToIntPtr(GCHandle.Alloc(component));
        return block;
    }

    public static bool Destroy(void* self)
    {
        if (!IsOurObject(self))
            return false;

        var block = (void**)self;
        var handle = GCHandle.FromIntPtr((IntPtr)block[HandleSlot]);
        if (handle.IsAllocated)
            handle.Free();

        NativeMemory.Free(self);
        return true;
    }

    private static bool IsOurObject(void* self) => self != null && ((void**)self)[0] == s_initDoneVtable;

    private static AddInObject Target(void* self, int baseOffset)
    {
        var block = (void**)((byte*)self - baseOffset);
        return (AddInObject)GCHandle.FromIntPtr((IntPtr)block[HandleSlot]).Target!;
    }

    private static string FromWide(char* text) => text == null ? string.Empty : new string(text);

    private static void ReportException(AddInObject? component, string where, Exception ex)
    {
        try
        {
            component?.Platform.AddError(AddInError.Fail, component.ExtensionName, where + ": " + ex.Message);
        }
        catch
        {
            // ничего не поделать — платформа недоступна
        }
    }

    // ---------------------------------------------------------------- vtables

    private static void** BuildInitDoneVtable()
    {
        var vt = (void**)NativeMemory.Alloc((nuint)(5 * sizeof(void*)));
        vt[0] = (delegate* unmanaged[Stdcall]<void*, uint, void*>)&Destructor;
        vt[1] = (delegate* unmanaged[Stdcall]<void*, void*, byte>)&Init;
        vt[2] = (delegate* unmanaged[Stdcall]<void*, void*, byte>)&SetMemManager;
        vt[3] = (delegate* unmanaged[Stdcall]<void*, int>)&GetInfo;
        vt[4] = (delegate* unmanaged[Stdcall]<void*, void>)&Done;
        return vt;
    }

    private static void** BuildLanguageVtable()
    {
        var vt = (void**)NativeMemory.Alloc((nuint)(17 * sizeof(void*)));
        vt[0] = (delegate* unmanaged[Stdcall]<void*, uint, void*>)&Destructor;
        vt[1] = (delegate* unmanaged[Stdcall]<void*, char**, byte>)&RegisterExtensionAs;
        vt[2] = (delegate* unmanaged[Stdcall]<void*, int>)&GetNProps;
        vt[3] = (delegate* unmanaged[Stdcall]<void*, char*, int>)&FindProp;
        vt[4] = (delegate* unmanaged[Stdcall]<void*, int, int, char*>)&GetPropName;
        vt[5] = (delegate* unmanaged[Stdcall]<void*, int, TVariant*, byte>)&GetPropVal;
        vt[6] = (delegate* unmanaged[Stdcall]<void*, int, TVariant*, byte>)&SetPropVal;
        vt[7] = (delegate* unmanaged[Stdcall]<void*, int, byte>)&IsPropReadable;
        vt[8] = (delegate* unmanaged[Stdcall]<void*, int, byte>)&IsPropWritable;
        vt[9] = (delegate* unmanaged[Stdcall]<void*, int>)&GetNMethods;
        vt[10] = (delegate* unmanaged[Stdcall]<void*, char*, int>)&FindMethod;
        vt[11] = (delegate* unmanaged[Stdcall]<void*, int, int, char*>)&GetMethodName;
        vt[12] = (delegate* unmanaged[Stdcall]<void*, int, int>)&GetNParams;
        vt[13] = (delegate* unmanaged[Stdcall]<void*, int, int, TVariant*, byte>)&GetParamDefValue;
        vt[14] = (delegate* unmanaged[Stdcall]<void*, int, byte>)&HasRetVal;
        vt[15] = (delegate* unmanaged[Stdcall]<void*, int, TVariant*, int, byte>)&CallAsProc;
        vt[16] = (delegate* unmanaged[Stdcall]<void*, int, TVariant*, TVariant*, int, byte>)&CallAsFunc;
        return vt;
    }

    private static void** BuildLocaleVtable()
    {
        var vt = (void**)NativeMemory.Alloc((nuint)(2 * sizeof(void*)));
        vt[0] = (delegate* unmanaged[Stdcall]<void*, uint, void*>)&Destructor;
        vt[1] = (delegate* unmanaged[Stdcall]<void*, char*, void>)&SetLocale;
        return vt;
    }

    // ------------------------------------------------------- IInitDoneBase

    /// <summary>Слот "scalar deleting destructor". Память объекта освобождает только DestroyObject.</summary>
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static void* Destructor(void* self, uint flags) => self;

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte Init(void* self, void* connection)
    {
        AddInObject? component = null;
        try
        {
            component = Target(self, 0);
            component.Platform.SetConnection(connection);
            return connection != null && component.OnInit() ? (byte)1 : (byte)0;
        }
        catch (Exception ex)
        {
            ReportException(component, "Init", ex);
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte SetMemManager(void* self, void* memory)
    {
        try
        {
            Target(self, 0).Platform.SetMemoryManager(memory);
            return memory != null ? (byte)1 : (byte)0;
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static int GetInfo(void* self) => ComponentVersion;

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static void Done(void* self)
    {
        try
        {
            Target(self, 0).OnDone();
        }
        catch
        {
            // Done не возвращает результат
        }
    }

    // ------------------------------------------------ ILanguageExtenderBase

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte RegisterExtensionAs(void* self, char** extensionName)
    {
        AddInObject? component = null;
        try
        {
            component = Target(self, LanguageOffset);
            if (extensionName == null)
                return 0;

            *extensionName = component.Platform.AllocString(component.ExtensionName);
            return *extensionName != null ? (byte)1 : (byte)0;
        }
        catch (Exception ex)
        {
            ReportException(component, "RegisterExtensionAs", ex);
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static int GetNProps(void* self)
    {
        try
        {
            return Target(self, LanguageOffset).Props.Length;
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static int FindProp(void* self, char* name)
    {
        try
        {
            return Target(self, LanguageOffset).FindProp(FromWide(name));
        }
        catch
        {
            return -1;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static char* GetPropName(void* self, int index, int alias)
    {
        try
        {
            var component = Target(self, LanguageOffset);
            var props = component.Props;
            if (index < 0 || index >= props.Length)
                return null;

            return component.Platform.AllocString(alias == 0 ? props[index].Name : props[index].Alias);
        }
        catch
        {
            return null;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte GetPropVal(void* self, int index, TVariant* value)
    {
        AddInObject? component = null;
        try
        {
            component = Target(self, LanguageOffset);
            if (value == null || index < 0 || index >= component.Props.Length || !component.Props[index].Readable)
                return 0;

            return component.GetProp(index, ref *value) ? (byte)1 : (byte)0;
        }
        catch (Exception ex)
        {
            ReportException(component, "GetPropVal", ex);
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte SetPropVal(void* self, int index, TVariant* value)
    {
        AddInObject? component = null;
        try
        {
            component = Target(self, LanguageOffset);
            if (value == null || index < 0 || index >= component.Props.Length || !component.Props[index].Writable)
                return 0;

            return component.SetProp(index, ref *value) ? (byte)1 : (byte)0;
        }
        catch (Exception ex)
        {
            ReportException(component, "SetPropVal", ex);
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte IsPropReadable(void* self, int index)
    {
        try
        {
            var props = Target(self, LanguageOffset).Props;
            return index >= 0 && index < props.Length && props[index].Readable ? (byte)1 : (byte)0;
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte IsPropWritable(void* self, int index)
    {
        try
        {
            var props = Target(self, LanguageOffset).Props;
            return index >= 0 && index < props.Length && props[index].Writable ? (byte)1 : (byte)0;
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static int GetNMethods(void* self)
    {
        try
        {
            return Target(self, LanguageOffset).Methods.Length;
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static int FindMethod(void* self, char* name)
    {
        try
        {
            return Target(self, LanguageOffset).FindMethod(FromWide(name));
        }
        catch
        {
            return -1;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static char* GetMethodName(void* self, int index, int alias)
    {
        try
        {
            var component = Target(self, LanguageOffset);
            var methods = component.Methods;
            if (index < 0 || index >= methods.Length)
                return null;

            return component.Platform.AllocString(alias == 0 ? methods[index].Name : methods[index].Alias);
        }
        catch
        {
            return null;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static int GetNParams(void* self, int index)
    {
        try
        {
            var methods = Target(self, LanguageOffset).Methods;
            return index >= 0 && index < methods.Length ? methods[index].ParamCount : 0;
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte GetParamDefValue(void* self, int methodIndex, int paramIndex, TVariant* value)
    {
        try
        {
            var component = Target(self, LanguageOffset);
            var methods = component.Methods;
            if (value == null || methodIndex < 0 || methodIndex >= methods.Length)
                return 0;

            var defaults = methods[methodIndex].Defaults;
            if (defaults == null || paramIndex < 0 || paramIndex >= defaults.Length)
                return 0;

            switch (defaults[paramIndex])
            {
                case int i:
                    Platform.SetInt(ref *value, i);
                    return 1;
                case uint u:
                    Platform.SetInt(ref *value, checked((int)u));
                    return 1;
                case double d:
                    Platform.SetDouble(ref *value, d);
                    return 1;
                case bool b:
                    Platform.SetBool(ref *value, b);
                    return 1;
                case string s:
                    return component.Platform.SetString(ref *value, s) ? (byte)1 : (byte)0;
                default:
                    return 0;
            }
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte HasRetVal(void* self, int index)
    {
        try
        {
            var methods = Target(self, LanguageOffset).Methods;
            return index >= 0 && index < methods.Length && methods[index].HasRetVal ? (byte)1 : (byte)0;
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte CallAsProc(void* self, int index, TVariant* args, int count)
    {
        AddInObject? component = null;
        try
        {
            component = Target(self, LanguageOffset);
            if (index < 0 || index >= component.Methods.Length)
                return 0;

            var unused = default(TVariant);
            var span = args == null ? Span<TVariant>.Empty : new Span<TVariant>(args, Math.Max(count, 0));
            return component.Call(index, ref unused, span) ? (byte)1 : (byte)0;
        }
        catch (Exception ex)
        {
            ReportException(component, "CallAsProc", ex);
            return 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static byte CallAsFunc(void* self, int index, TVariant* result, TVariant* args, int count)
    {
        AddInObject? component = null;
        try
        {
            component = Target(self, LanguageOffset);
            if (result == null || index < 0 || index >= component.Methods.Length)
                return 0;

            var span = args == null ? Span<TVariant>.Empty : new Span<TVariant>(args, Math.Max(count, 0));
            return component.Call(index, ref *result, span) ? (byte)1 : (byte)0;
        }
        catch (Exception ex)
        {
            ReportException(component, "CallAsFunc", ex);
            return 0;
        }
    }

    // ------------------------------------------------------------ LocaleBase

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static void SetLocale(void* self, char* locale)
    {
        try
        {
            Target(self, LocaleOffset).OnSetLocale(FromWide(locale));
        }
        catch
        {
            // SetLocale не возвращает результат
        }
    }
}
