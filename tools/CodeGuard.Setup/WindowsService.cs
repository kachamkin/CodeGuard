using System.ComponentModel;
using System.Runtime.InteropServices;

namespace CodeGuard.Setup;

/// <summary>Регистрация, запуск, остановка и удаление службы Windows (advapi32, LocalSystem, автозапуск).</summary>
internal static partial class WindowsService
{
    private const uint ScManagerAllAccess = 0xF003F;
    private const uint ServiceAllAccess = 0xF01FF;
    private const uint ServiceWin32OwnProcess = 0x10;
    private const uint ServiceAutoStart = 2;
    private const uint ServiceErrorNormal = 1;
    private const uint ServiceControlStop = 1;
    private const uint StateStopped = 1;
    private const uint StateRunning = 4;
    private const uint ConfigDescription = 1;
    private const uint ConfigFailureActions = 2;
    private const int ErrorServiceAlreadyRunning = 1056;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ScAction
    {
        public uint Type;
        public uint Delay;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FailureActions
    {
        public uint ResetPeriod;
        public IntPtr RebootMessage;
        public IntPtr Command;
        public uint ActionCount;
        public IntPtr Actions;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr OpenSCManager(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", EntryPoint = "CreateServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr CreateService(IntPtr manager, string name, string displayName, uint access, uint type,
        uint start, uint errorControl, string binaryPath, string? group, IntPtr tagId, string? dependencies,
        string? account, string? password);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr OpenService(IntPtr manager, string name, uint access);

    [LibraryImport("advapi32.dll", EntryPoint = "StartServiceW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool StartService(IntPtr service, uint argc, IntPtr argv);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ControlService(IntPtr service, uint control, out ServiceStatus status);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceStatus(IntPtr service, out ServiceStatus status);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteService(IntPtr service);

    [LibraryImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ChangeServiceConfig2(IntPtr service, uint level, IntPtr info);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(IntPtr handle);

    /// <summary>
    /// Создаёт службу (прежнюю с тем же именем сначала останавливает и удаляет). account — учётная запись
    /// (например, "NT SERVICE\CodeGuardLicense", виртуальная, создаётся автоматически); null — LocalSystem.
    /// </summary>
    public static void Install(string name, string displayName, string description, string commandLine, string? account)
    {
        Remove(name);

        var manager = OpenManager();
        try
        {
            var service = CreateService(manager, name, displayName, ServiceAllAccess, ServiceWin32OwnProcess,
                ServiceAutoStart, ServiceErrorNormal, commandLine, null, IntPtr.Zero, null, account, null);
            if (service == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Не удалось создать службу " + name);

            try
            {
                SetDescription(service, description);
                SetRestartOnFailure(service);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    /// <summary>Запускает службу и ждёт состояния «работает»; если она сразу остановилась — исключение.</summary>
    public static void Start(string name, TimeSpan timeout)
    {
        WithService(name, ServiceAllAccess, service =>
        {
            if (!StartService(service, 0, IntPtr.Zero) && Marshal.GetLastPInvokeError() != ErrorServiceAlreadyRunning)
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Не удалось запустить службу " + name);

            var deadline = DateTime.UtcNow + timeout;
            while (DateTime.UtcNow < deadline)
            {
                if (!QueryServiceStatus(service, out var status))
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "QueryServiceStatus");
                if (status.CurrentState == StateRunning)
                    return true;
                if (status.CurrentState == StateStopped)
                    throw new InvalidOperationException("Служба " + name + " остановилась сразу после запуска (код " +
                        status.Win32ExitCode + "/" + status.ServiceSpecificExitCode +
                        "). Подробности — в журнале событий Windows «Приложение».");
                Thread.Sleep(250);
            }

            throw new TimeoutException("Служба " + name + " не запустилась за " + (int)timeout.TotalSeconds + " с");
        });
    }

    /// <summary>Останавливает (если запущена) и удаляет службу. Нет службы — ничего не делает.</summary>
    public static void Remove(string name)
    {
        var manager = OpenManager();
        try
        {
            var service = OpenService(manager, name, ServiceAllAccess);
            if (service == IntPtr.Zero)
                return; // службы нет

            try
            {
                if (QueryServiceStatus(service, out var status) && status.CurrentState != StateStopped)
                {
                    ControlService(service, ServiceControlStop, out _);
                    var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
                    while (DateTime.UtcNow < deadline && QueryServiceStatus(service, out status) && status.CurrentState != StateStopped)
                        Thread.Sleep(250);
                }

                DeleteService(service);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    private static void SetDescription(IntPtr service, string description)
    {
        var text = Marshal.StringToHGlobalUni(description);
        try
        {
            var info = Marshal.AllocHGlobal(IntPtr.Size);
            try
            {
                Marshal.WriteIntPtr(info, text);
                ChangeServiceConfig2(service, ConfigDescription, info);
            }
            finally
            {
                Marshal.FreeHGlobal(info);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(text);
        }
    }

    /// <summary>Перезапуск при сбое: две попытки через 5 и 30 с, сброс счётчика через сутки.</summary>
    private static void SetRestartOnFailure(IntPtr service)
    {
        const uint scActionRestart = 1;
        var actions = new[]
        {
            new ScAction { Type = scActionRestart, Delay = 5000 },
            new ScAction { Type = scActionRestart, Delay = 30000 },
        };

        var actionsPtr = Marshal.AllocHGlobal(Marshal.SizeOf<ScAction>() * actions.Length);
        try
        {
            for (var i = 0; i < actions.Length; i++)
                Marshal.StructureToPtr(actions[i], actionsPtr + i * Marshal.SizeOf<ScAction>(), false);

            var failure = new FailureActions
            {
                ResetPeriod = 86400,
                RebootMessage = IntPtr.Zero,
                Command = IntPtr.Zero,
                ActionCount = (uint)actions.Length,
                Actions = actionsPtr,
            };

            var failurePtr = Marshal.AllocHGlobal(Marshal.SizeOf<FailureActions>());
            try
            {
                Marshal.StructureToPtr(failure, failurePtr, false);
                ChangeServiceConfig2(service, ConfigFailureActions, failurePtr);
            }
            finally
            {
                Marshal.FreeHGlobal(failurePtr);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(actionsPtr);
        }
    }

    private static IntPtr OpenManager()
    {
        var manager = OpenSCManager(null, null, ScManagerAllAccess);
        if (manager == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "Нет доступа к диспетчеру служб (нужны права администратора)");
        return manager;
    }

    private static void WithService(string name, uint access, Func<IntPtr, bool> action)
    {
        var manager = OpenManager();
        try
        {
            var service = OpenService(manager, name, access);
            if (service == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Служба " + name + " не найдена");
            try
            {
                action(service);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }
}
