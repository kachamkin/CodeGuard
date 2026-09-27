using System.Runtime.InteropServices;

namespace CodeGuard.Native;

/// <summary>
/// Экспортируемые функции внешней компоненты (ComponentBase.h):
///   long long GetClassObject(const WCHAR_T* name, IComponentBase** pIntf);
///   long DestroyObject(IComponentBase** pIntf);
///   const WCHAR_T* GetClassNames();
///   AppCapabilities SetPlatformCapabilities(const AppCapabilities capabilities);
/// </summary>
public static unsafe class Exports
{
    /// <summary>Список классов компоненты через '|'. Для каждого — фабрика объекта.</summary>
    private static readonly (string Name, Func<AddInObject> Create)[] s_classes =
    {
        ("CodeGuard", static () => new CodeGuardAddIn()),
    };

    private static IntPtr s_classNames;
    private static int s_platformCapabilities = -1;

    private const int AppCapabilities1 = 1;
    private const int AppCapabilitiesLast = AppCapabilities1;

    public static int PlatformCapabilities => s_platformCapabilities;

    [UnmanagedCallersOnly(EntryPoint = "GetClassNames")]
    public static char* GetClassNames()
    {
        try
        {
            var names = s_classNames;
            if (names != IntPtr.Zero)
                return (char*)names;

            var joined = string.Join("|", s_classes.Select(static c => c.Name));
            var buffer = (char*)NativeMemory.Alloc((nuint)(joined.Length + 1) * sizeof(char));
            joined.AsSpan().CopyTo(new Span<char>(buffer, joined.Length));
            buffer[joined.Length] = (char)0;

            var previous = Interlocked.CompareExchange(ref s_classNames, (IntPtr)buffer, IntPtr.Zero);
            if (previous != IntPtr.Zero)
            {
                NativeMemory.Free(buffer);
                return (char*)previous;
            }

            return buffer;
        }
        catch
        {
            return null;
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "GetClassObject")]
    public static long GetClassObject(char* className, void** pInterface)
    {
        try
        {
            if (className == null || pInterface == null || *pInterface != null)
                return 0;

            var requested = new string(className);
            foreach (var (name, create) in s_classes)
            {
                if (string.Equals(name, requested, StringComparison.OrdinalIgnoreCase))
                {
                    var created = ComponentHost.Create(create());
                    *pInterface = created;
                    return (long)(IntPtr)created;
                }
            }

            return 0;
        }
        catch
        {
            return 0;
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "DestroyObject")]
    public static int DestroyObject(void** pInterface)
    {
        try
        {
            if (pInterface == null || *pInterface == null)
                return -1;

            if (!ComponentHost.Destroy(*pInterface))
                return -1;

            *pInterface = null;
            return 0;
        }
        catch
        {
            return -1;
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "SetPlatformCapabilities")]
    public static int SetPlatformCapabilities(int capabilities)
    {
        s_platformCapabilities = capabilities;
        return AppCapabilitiesLast;
    }
}
