# Проверка интерфейса MSI: мастер проходится оконными сообщениями (без эмуляции клавиатуры),
# каждый шаг снимается в test\installer\out\ui-*.png. Требует прав администратора и рабочего стола.
#   1. проход 1: пустой пароль → окно ошибки CgErrorDlg, отмена;
#   2. проход 2: поля заполнены заранее свойствами → все диалоги → «Установить» → служба работает;
#   3. тихое удаление.
# Запускать после test\installer\run.ps1 (нужен собранный MSI и тестовые ресурсы в out).
param([int]$Port = 19796)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$out = Join-Path $PSScriptRoot "out"
if (-not (Test-Path (Join-Path $out "run-state.json"))) { throw "Сначала выполните test\installer\run.ps1 (нет run-state.json)" }
$password = (Get-Content (Join-Path $out "run-state.json") -Raw | ConvertFrom-Json).client   # пароль client.pfx из run.ps1
$msi = Join-Path $root "tools\CodeGuard.Installer\bin\Release\CodeGuardLicenseServer.msi"
$title = "Установка CodeGuard License Server"
$fail = 0
function Check($n, $c, $d = "") { if ($c) { Write-Host "[ OK ] $n $d" } else { Write-Host "[FAIL] $n $d" -ForegroundColor Red; $script:fail++ } }

Add-Type -AssemblyName System.Drawing
Add-Type -ReferencedAssemblies System.Drawing @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class Ui
{
    private delegate bool EnumProc(IntPtr hwnd, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumProc proc, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, EnumProc proc, IntPtr lParam);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextW(IntPtr hwnd, StringBuilder text, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassNameW(IntPtr hwnd, StringBuilder text, int max);
    [DllImport("user32.dll")] private static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    [DllImport("user32.dll")] private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
    [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();
    /// <summary>Координаты окон в физических пикселях (иначе снимок обрезается при масштабе > 100%).</summary>
    public static void DpiAware() { SetProcessDPIAware(); }
    [StructLayout(LayoutKind.Sequential)] private struct RECT { public int Left, Top, Right, Bottom; }

    public static string Text(IntPtr h) { var sb = new StringBuilder(1024); GetWindowTextW(h, sb, sb.Capacity); return sb.ToString(); }
    public static string Class(IntPtr h) { var sb = new StringBuilder(256); GetClassNameW(h, sb, sb.Capacity); return sb.ToString(); }

    /// <summary>Видимые окна верхнего уровня всех процессов с заголовком title.</summary>
    public static List<IntPtr> Windows(string title)
    {
        var list = new List<IntPtr>();
        EnumWindows((h, _) => { if (IsWindowVisible(h) && Text(h) == title) list.Add(h); return true; }, IntPtr.Zero);
        return list;
    }

    public static List<IntPtr> Children(IntPtr parent)
    {
        var list = new List<IntPtr>();
        EnumChildWindows(parent, (h, _) => { list.Add(h); return true; }, IntPtr.Zero);
        return list;
    }

    /// <summary>Окно с заголовком title, у которого есть видимый дочерний элемент с текстом, содержащим marker.</summary>
    public static IntPtr FindWithText(string title, string marker)
    {
        foreach (var w in Windows(title))
            foreach (var c in Children(w))
                if (IsWindowVisible(c) && Text(c).IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                    return w;
        return IntPtr.Zero;
    }

    /// <summary>Нажимает видимую доступную кнопку/флажок, текст которой содержит подстроку.</summary>
    public static bool Click(IntPtr dialog, string contains)
    {
        foreach (var c in Children(dialog))
            if (Class(c) == "Button" && IsWindowVisible(c) && IsWindowEnabled(c) && Text(c).Replace("&", "").IndexOf(contains, StringComparison.OrdinalIgnoreCase) >= 0)
            {
                PostMessageW(c, 0x00F5, IntPtr.Zero, IntPtr.Zero); // BM_CLICK
                return true;
            }
        return false;
    }

    public static string Buttons(IntPtr dialog)
    {
        var sb = new StringBuilder();
        foreach (var c in Children(dialog))
            if (Class(c) == "Button") sb.Append("[" + Text(c) + (IsWindowEnabled(c) ? "" : " (off)") + "] ");
        return sb.ToString();
    }

    public static void Screenshot(IntPtr hwnd, string file)
    {
        RECT r; GetWindowRect(hwnd, out r);
        using (var bmp = new System.Drawing.Bitmap(Math.Max(1, r.Right - r.Left), Math.Max(1, r.Bottom - r.Top)))
        {
            using (var g = System.Drawing.Graphics.FromImage(bmp))
            {
                var hdc = g.GetHdc();
                try { PrintWindow(hwnd, hdc, 2); } finally { g.ReleaseHdc(hdc); }
            }
            bmp.Save(file, System.Drawing.Imaging.ImageFormat.Png);
        }
    }

    [DllImport("user32.dll")] private static extern IntPtr GetDlgItem(IntPtr dialog, int id);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wParam, string lParam);

    /// <summary>
    /// Выбор файла в стандартном окне «Открыть»: путь в поле имени файла (cmb13 = 1148 → его Edit), затем IDOK.
    /// </summary>
    public static bool ChooseFile(IntPtr openDialog, string path)
    {
        var combo = GetDlgItem(openDialog, 1148);
        IntPtr edit = IntPtr.Zero;
        if (combo != IntPtr.Zero)
            foreach (var c in Children(combo)) if (Class(c) == "Edit") { edit = c; break; }
        if (edit == IntPtr.Zero)
            foreach (var c in Children(openDialog)) if (Class(c) == "Edit" && IsWindowVisible(c)) { edit = c; break; }
        if (edit == IntPtr.Zero)
            return false;

        SendMessageW(edit, 0x000C, IntPtr.Zero, path); // WM_SETTEXT
        PostMessageW(openDialog, 0x0111, new IntPtr(1), IntPtr.Zero); // WM_COMMAND IDOK
        return true;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")]
    private static extern IntPtr SendMessageText(IntPtr hwnd, uint msg, IntPtr wParam, StringBuilder lParam);

    /// <summary>
    /// Тексты видимых полей ввода диалога (через «|»). У MSI поля ввода — RichEdit20W; их содержимое чужого
    /// процесса читается только через WM_GETTEXT (GetWindowText для него вернёт пусто).
    /// </summary>
    public static string EditTexts(IntPtr dialog)
    {
        var sb = new StringBuilder();
        foreach (var c in Children(dialog))
        {
            if (Class(c).IndexOf("Edit", StringComparison.OrdinalIgnoreCase) < 0 || !IsWindowVisible(c))
                continue;
            var length = (int)SendMessageW(c, 0x000E, IntPtr.Zero, IntPtr.Zero); // WM_GETTEXTLENGTH
            var text = new StringBuilder(length + 1);
            SendMessageText(c, 0x000D, new IntPtr(text.Capacity), text); // WM_GETTEXT
            sb.Append(text).Append('|');
        }
        return sb.ToString();
    }
}
"@

[Ui]::DpiAware()

function Wait-Dialog([string]$marker, [int]$timeoutMs = 30000) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        $h = [Ui]::FindWithText($title, $marker)
        if ($h -ne [IntPtr]::Zero) { Start-Sleep -Milliseconds 700; return $h }
        Start-Sleep -Milliseconds 150
    }
    throw "Диалог с текстом «$marker» не появился"
}

function Step([string]$marker, [string]$shot, [string]$button) {
    $h = Wait-Dialog $marker
    if ($shot) { [Ui]::Screenshot($h, (Join-Path $out $shot)) }
    if ($button) {
        # MSI пересоздаёт окна при смене диалога — при неудаче ищем диалог заново
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not [Ui]::Click($h, $button)) {
            if ($sw.ElapsedMilliseconds -gt 8000) { throw "Кнопка «$button» не найдена: " + [Ui]::Buttons($h) }
            Start-Sleep -Milliseconds 300
            $h = Wait-Dialog $marker
        }
    }
    return $h
}

$server = "CodeGuardLicense"
try {
    # --- Проход 1: пустой пароль → ошибка, затем отмена
    Write-Host "Pass 1: validation"
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`"" -PassThru
    Step "приветствует" "ui-1-welcome.png" "Далее" | Out-Null
    $lic = Step "лицензионн" "ui-2-license.png" $null
    [Ui]::Click($lic, "принимаю") | Out-Null; Start-Sleep -Milliseconds 400
    [Ui]::Click($lic, "Далее") | Out-Null
    Step "папк" "ui-3-installdir.png" "Далее" | Out-Null
    Step "Ключ сервера" "ui-4-cert.png" "Далее" | Out-Null
    Step "Защищаемый продукт" "" "Далее" | Out-Null
    $err = Wait-Dialog "Укажите путь к файлу"
    [Ui]::Screenshot($err, (Join-Path $out "ui-4a-error.png"))
    Check "empty payload shows error dialog" ($err -ne [IntPtr]::Zero)
    # «ОК» в русской локализации WixUI — кириллицей
    if (-not ([Ui]::Click($err, "ОК") -or [Ui]::Click($err, "OK"))) { throw "Кнопка ОК не найдена: " + [Ui]::Buttons($err) }
    Start-Sleep -Milliseconds 700
    Step "Защищаемый продукт" "" "Отмена" | Out-Null
    Step "Действительно отменить" "" "Да" | Out-Null
    Step "прерван" "" "Готово" | Out-Null
    $p.WaitForExit(20000) | Out-Null

    # --- Проход 2: всё заполнено заранее → установка через интерфейс
    Write-Host "Pass 2: full install via UI"
    $pre = "CG_PAYLOAD=`"$(Join-Path $out 'Demo.epf')`" CG_PRODUCT=`"Demo`" " +
           "CG_CLIENTCER=`"$(Join-Path $out 'client.cer')`" CG_LICENSEDTO=`"UI Test`" CG_MAXCONN=`"1`" CG_PORT=`"$Port`""
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" $pre" -PassThru
    Step "приветствует" "" "Далее" | Out-Null
    $lic = Wait-Dialog "лицензионн"
    [Ui]::Click($lic, "принимаю") | Out-Null; Start-Sleep -Milliseconds 400
    [Ui]::Click($lic, "Далее") | Out-Null
    Step "папк" "" "Далее" | Out-Null
    Step "Ключ сервера" "ui-5-cert-filled.png" "Далее" | Out-Null

    # «Обзор…»: выбираем другой файл (Demo2.epf) — установиться должен именно он
    $chosen = Join-Path $out "Demo2.epf"
    $chosenContent = [System.Text.Encoding]::UTF8.GetBytes("chosen via Browse " + [guid]::NewGuid())
    [System.IO.File]::WriteAllBytes($chosen, $chosenContent)
    $payloadDlg = Step "Защищаемый продукт" "" "Обзор"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $open = [IntPtr]::Zero
    while ($open -eq [IntPtr]::Zero -and $sw.ElapsedMilliseconds -lt 15000) {
        $w = [Ui]::Windows("Защищаемый файл"); if ($w.Count -gt 0) { $open = $w[0] } else { Start-Sleep -Milliseconds 200 }
    }
    Check "Browse opens the file dialog" ($open -ne [IntPtr]::Zero)
    if ($open -ne [IntPtr]::Zero) {
        Start-Sleep -Milliseconds 800
        [Ui]::Screenshot($open, (Join-Path $out "ui-6a-browse.png"))
        Check "file chosen in the dialog" ([Ui]::ChooseFile($open, $chosen))
    }
    Start-Sleep -Milliseconds 1200
    $payloadDlg = Wait-Dialog "Защищаемый продукт"
    $edits = [Ui]::EditTexts($payloadDlg)
    Check "chosen path shown in the payload field" ($edits.Contains($chosen)) $edits
    [Ui]::Screenshot($payloadDlg, (Join-Path $out "ui-6-payload.png"))
    Step "Защищаемый продукт" "" "Далее" | Out-Null
    Step "Первая лицензия" "ui-7-license.png" "Далее" | Out-Null
    Step "Установить" "ui-8-ready.png" "Установить" | Out-Null
    $done = Wait-Dialog "завершен" 180000
    [Ui]::Screenshot($done, (Join-Path $out "ui-9-finish.png"))
    Check "wizard reached the finish page" ($done -ne [IntPtr]::Zero)
    [Ui]::Click($done, "Готово") | Out-Null
    $p.WaitForExit(30000) | Out-Null
    Check "UI install exit code 0" ($p.ExitCode -eq 0) ("code=" + $p.ExitCode)
    $svc = Get-Service -Name $server -ErrorAction SilentlyContinue
    Check "service running after UI install" ($svc -and $svc.Status -eq "Running")

    # Сервер выдаёт именно файл, выбранный через «Обзор…»
    . (Join-Path $PSScriptRoot "..\setup\tls-client.ps1")
    $installFolder = Join-Path ${env:ProgramFiles} "Andrey Kachamkin\CodeGuard License Server"
    # Активация: производитель подписывает черновик licenses.json (serverKeyId вписан установкой)
    & (Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe") sign-licenses --in (Join-Path $installFolder "licenses.json") --key (Join-Path $root "test\keys\vendor-test.key") --yes 1 | Out-Null
    Start-Sleep -Seconds 4
    try {
        $received = Get-Product $Port (Join-Path $installFolder "server.cer") (Join-Path $out "client.pfx") $password "Demo"
        Check "server serves the file chosen via Browse" ([System.Linq.Enumerable]::SequenceEqual([byte[]]$received, [byte[]]$chosenContent))
    } catch { Check "server serves the file chosen via Browse" $false $_.Exception.Message }
}
finally {
    Get-Process msiexec -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -eq $title } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Process msiexec.exe -ArgumentList "/x `"$msi`" /qn" -Wait | Out-Null
    & sc.exe delete $server *>$null
    # Ключ сервера в TPM удаление MSI оставляет — тест убирает его сам
    $setupExe = Join-Path $root "tools\CodeGuard.Setup\bin\Release\net10.0\win-x64\publish\CodeGuard.Setup.exe"
    if (Test-Path $setupExe) { & $setupExe remove --service-name $server --remove-cert 1 | Out-Null }
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "Installer UI OK (screenshots: $out\ui-*.png)" -ForegroundColor Green
exit 0
