# Проверка диалога пароля (CredUIPromptForCredentialsW): требует интерактивного рабочего стола.
# Запускает host.exe --prompt на артефактах test\run.ps1 и отвечает на диалог за пользователя
# оконными сообщениями (WM_SETTEXT в поле пароля, WM_COMMAND IDOK/IDCANCEL) — без эмуляции клавиатуры,
# поэтому ввод не может попасть в чужое окно:
#   1) неверный пароль -> диалог должен появиться снова;
#   2) верный пароль   -> данные получены;
#   3) отмена          -> ИзвлечьДанные возвращает Неопределено и Отменено = Истина.
# Скриншоты диалога сохраняются в test\out\prompt-*.png.
param(
    [string]$Password,          # по умолчанию — из test\out\run-state.json (случайные пароли, их пишет test\run.ps1)
    [string]$ServerPassword,
    [int]$Port = 19781
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$out = Join-Path $PSScriptRoot "out"
$hostExe = Join-Path $PSScriptRoot "host\host.exe"
$serverExe = Join-Path $root "tools\CodeGuard.LicenseServer\bin\Release\net10.0\win-x64\publish\CodeGuard.LicenseServer.exe"
if (-not (Test-Path $hostExe) -or -not (Test-Path (Join-Path $out "dist\CodeGuard.dll")) -or -not (Test-Path (Join-Path $out "server.pfx")) -or
    -not (Test-Path (Join-Path $out "run-state.json"))) {
    throw "Сначала выполните test\run.ps1 (нужны host.exe, DLL, сертификаты, пароли и продукт)"
}
$saved = Get-Content (Join-Path $out "run-state.json") -Raw | ConvertFrom-Json
if (-not $Password) { $Password = $saved.user }
if (-not $ServerPassword) { $ServerPassword = $saved.server }

Add-Type -AssemblyName System.Drawing
Add-Type -ReferencedAssemblies System.Drawing @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class Dialog
{
    private delegate bool EnumProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumProc proc, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, EnumProc proc, IntPtr lParam);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextW(IntPtr hwnd, StringBuilder text, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassNameW(IntPtr hwnd, StringBuilder text, int max);
    [DllImport("user32.dll")] private static extern int GetWindowLongW(IntPtr hwnd, int index);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wParam, string lParam);
    [DllImport("user32.dll")] private static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    [DllImport("user32.dll")] private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
    [StructLayout(LayoutKind.Sequential)] private struct RECT { public int Left, Top, Right, Bottom; }

    private const int GWL_STYLE = -16;
    private const int ES_PASSWORD = 0x20;
    private const uint WM_SETTEXT = 0x000C;
    private const uint WM_COMMAND = 0x0111;

    public static string Text(IntPtr hwnd) { var sb = new StringBuilder(512); GetWindowTextW(hwnd, sb, sb.Capacity); return sb.ToString(); }
    public static string Class(IntPtr hwnd) { var sb = new StringBuilder(256); GetClassNameW(hwnd, sb, sb.Capacity); return sb.ToString(); }

    /// <summary>Видимое окно верхнего уровня процесса pid с заголовком title (или IntPtr.Zero).</summary>
    public static IntPtr Find(uint pid, string title)
    {
        IntPtr found = IntPtr.Zero;
        EnumWindows((hwnd, _) =>
        {
            uint owner;
            GetWindowThreadProcessId(hwnd, out owner);
            if (owner == pid && IsWindowVisible(hwnd) && Text(hwnd) == title) { found = hwnd; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    public static List<IntPtr> Children(IntPtr parent)
    {
        var list = new List<IntPtr>();
        EnumChildWindows(parent, (hwnd, _) => { list.Add(hwnd); return true; }, IntPtr.Zero);
        return list;
    }

    /// <summary>Описание дочерних окон для диагностики.</summary>
    public static string Describe(IntPtr parent)
    {
        var sb = new StringBuilder();
        foreach (var child in Children(parent))
            sb.AppendFormat("  {0} \"{1}\" style=0x{2:X8} visible={3}\n", Class(child), Text(child), GetWindowLongW(child, GWL_STYLE), IsWindowVisible(child));
        return sb.ToString();
    }

    public static bool SetPassword(IntPtr dialog, string password)
    {
        foreach (var child in Children(dialog))
        {
            if (Class(child) == "Edit" && IsWindowVisible(child))
            {
                SendMessageW(child, WM_SETTEXT, IntPtr.Zero, password);
                return true;
            }
        }
        return false;
    }

    public static void Command(IntPtr dialog, int id) { PostMessageW(dialog, WM_COMMAND, new IntPtr(id), IntPtr.Zero); }

    private const uint BM_CLICK = 0x00F5;

    /// <summary>Нажимает кнопку/чекбокс, чей текст содержит подстроку (для чекбокса «Показать пароль»).</summary>
    public static bool Click(IntPtr dialog, string contains)
    {
        foreach (var child in Children(dialog))
            if (Class(child) == "Button" && Text(child).IndexOf(contains, StringComparison.OrdinalIgnoreCase) >= 0)
            {
                SendMessageEmpty(child, BM_CLICK);
                return true;
            }
        return false;
    }

    [DllImport("user32.dll")] private static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);
    private static void SendMessageEmpty(IntPtr hwnd, uint msg) { SendMessageW(hwnd, msg, IntPtr.Zero, IntPtr.Zero); }

    /// <summary>Снимок самого окна (PrintWindow), даже если оно перекрыто другими окнами.</summary>
    public static void Screenshot(IntPtr hwnd, string file)
    {
        const uint PW_RENDERFULLCONTENT = 2;
        RECT r;
        GetWindowRect(hwnd, out r);
        using (var bmp = new System.Drawing.Bitmap(r.Right - r.Left, r.Bottom - r.Top))
        {
            using (var g = System.Drawing.Graphics.FromImage(bmp))
            {
                var hdc = g.GetHdc();
                try { PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT); }
                finally { g.ReleaseHdc(hdc); }
            }
            bmp.Save(file, System.Drawing.Imaging.ImageFormat.Png);
        }
    }
}
"@

$IDOK = 1
$IDCANCEL = 2

# Ждёт диалог CodeGuard процесса host.exe, отличный от предыдущего (или появившийся заново после закрытия)
function Wait-Dialog([int]$processId, [IntPtr]$previous = [IntPtr]::Zero, [int]$timeoutMs = 15000) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $seenGone = $previous -eq [IntPtr]::Zero
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        $current = [Dialog]::Find([uint32]$processId, "CodeGuard")
        if ($current -eq [IntPtr]::Zero) {
            $seenGone = $true
        }
        elseif ($current -ne $previous -or $seenGone) {
            Start-Sleep -Milliseconds 600   # дать диалогу дорисоваться
            return $current
        }
        Start-Sleep -Milliseconds 50
    }
    throw "Диалог пароля не появился за $timeoutMs мс"
}

function Answer([IntPtr]$dialog, [string]$password, [string]$screenshot) {
    if ($screenshot) { [Dialog]::Screenshot($dialog, (Join-Path $out $screenshot)) }
    if (-not [Dialog]::SetPassword($dialog, $password)) {
        Write-Host ([Dialog]::Describe($dialog))
        throw "Поле пароля в диалоге не найдено"
    }
    [Dialog]::Command($dialog, $IDOK)
}

# Сервер лицензий на время проверки (артефакты test\run.ps1)
$server = Start-Process -FilePath $serverExe -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out "prompt-server.log") -ArgumentList @(
    "--licenses", "`"$(Join-Path $out 'licenses.json')`"", "--products", "`"$(Join-Path $out 'products')`"", "--port", "$Port",
    "--cert", "`"$(Join-Path $out 'server.pfx')`"", "--cert-password", $ServerPassword, "--state", "`"$(Join-Path $out 'state')`"")
Start-Sleep -Seconds 2
if ($server.HasExited) { throw "license server exited" }

$stdout = Join-Path $out "prompt.txt"
$process = Start-Process -FilePath $hostExe -PassThru -NoNewWindow -RedirectStandardOutput $stdout `
    -ArgumentList @("--prompt", "`"$(Join-Path $out 'dist\CodeGuard.dll')`"", "127.0.0.1:$Port", "`"$(Join-Path $out 'server.cer')`"",
        "Protected", "`"$(Join-Path $out 'user.pfx')`"", "`"$(Join-Path $out 'Protected.epf')`"")

try {
    Write-Host "1: wrong password (demonstrate 'show password' toggle)"
    $dialog1 = Wait-Dialog $process.Id
    # Наберём пароль, снимем замаскированный вид, затем нажмём «Показать пароль» и снимем раскрытый
    [Dialog]::SetPassword($dialog1, "Sh0wMe!") | Out-Null
    Start-Sleep -Milliseconds 200
    [Dialog]::Screenshot($dialog1, (Join-Path $out "prompt-1-initial.png"))
    if (-not [Dialog]::Click($dialog1, "Показать")) { throw "Чекбокс «Показать пароль» не найден" }
    Start-Sleep -Milliseconds 300
    [Dialog]::Screenshot($dialog1, (Join-Path $out "prompt-3-shown.png"))
    Answer $dialog1 "wrong-password" $null

    Write-Host "2: correct password (dialog should come back with an error hint)"
    $dialog2 = Wait-Dialog $process.Id $dialog1
    Answer $dialog2 $Password "prompt-2-retry.png"

    Write-Host "3: cancel"
    $dialog3 = Wait-Dialog $process.Id $dialog2
    [Dialog]::Command($dialog3, $IDCANCEL)

    if (-not $process.WaitForExit(15000)) { throw "host.exe did not exit" }
}
finally {
    if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force }
    if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force }
}

Get-Content $stdout -Encoding UTF8
exit $process.ExitCode
