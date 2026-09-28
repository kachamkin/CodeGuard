# Проверка setup.exe (WiX Burn) сервера лицензий. Требует прав администратора.
#   1. тихая установка setup.exe /quiet с полями мастера как переменными пакета;
#   2. служба работает; после подписи лицензий производителем клиент получает продукт по взаимному TLS;
#   3. setup.exe /uninstall /quiet — служба, файлы и запись в «Программах и компонентах» убраны;
#   4. запуск без параметров показывает собственный мастер MSI (снимок test\installer\out\bundle-ui.png), отмена.
param([int]$Port = 19797)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$out = Join-Path $PSScriptRoot "out"
$setup = Join-Path $root "tools\CodeGuard.Bootstrapper\bin\Release\CodeGuardLicenseServerSetup.exe"
$installFolder = Join-Path ${env:ProgramFiles} "Andrey Kachamkin\CodeGuard License Server"
$service = "CodeGuardLicense"
$fail = 0
function Check($n, $c, $d = "") { if ($c) { Write-Host "[ OK ] $n $d" } else { Write-Host "[FAIL] $n $d" -ForegroundColor Red; $script:fail++ } }
# Записи удаления продукта; SystemComponent=1 — скрыта из «Программ и компонентов» (так пакет Burn прячет свой MSI)
function Arp([switch]$All) { @(Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -eq "CodeGuard License Server" -and ($All -or $_.SystemComponent -ne 1) }) }

. (Join-Path $PSScriptRoot "..\setup\tls-client.ps1")
. (Join-Path $PSScriptRoot "firewall.ps1")
Remove-CgFirewallRules

foreach ($need in "client.cer", "client.pfx", "run-state.json", "Demo.epf") {
    if (-not (Test-Path (Join-Path $out $need))) { throw "Сначала выполните test\installer\run.ps1 (нет $need)" }
}
$password = (Get-Content (Join-Path $out "run-state.json") -Raw | ConvertFrom-Json).client
# setup.exe собирается здесь же с тестовым ключом производителя (боевая сборка тестовую подпись не примет)
$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if ((Test-Path $vsInstaller) -and (($env:PATH -split ";") -notcontains $vsInstaller)) { $env:PATH = "$vsInstaller;$env:PATH" }
Write-Host "Building setup.exe with the test vendor key..."
dotnet build (Join-Path $root "tools\CodeGuard.Bootstrapper") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "bootstrapper build failed" }

$burnLog = Join-Path $out "bundle-install.log"
try {
    Write-Host "=== setup.exe /quiet ==="
    $args = "/quiet /log `"$burnLog`" " +
            "CG_PAYLOAD=`"$(Join-Path $out 'Demo.epf')`" CG_PRODUCT=Demo CG_CLIENTCER=`"$(Join-Path $out 'client.cer')`" " +
            "CG_LICENSEDTO=`"Bundle Test`" CG_MAXCONN=2 CG_PORT=$Port"
    $p = Start-Process $setup -ArgumentList $args -Wait -PassThru
    Check "setup.exe install exit code 0" ($p.ExitCode -eq 0) ("code=" + $p.ExitCode)

    $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
    Check "service running" ($svc -and $svc.Status -eq "Running")
    Check "component zip installed" (Test-Path (Join-Path $installFolder "CodeGuard.zip"))
    Check "no firewall rule without network access (CG_BINDANY not set)" (@(Get-CgFirewallRules).Count -eq 0)
    $arp = @(Arp)
    Check "one visible entry in Programs and Features (bundle)" ($arp.Count -eq 1) ("visible=" + $arp.Count + ", all=" + @(Arp -All).Count)
    Arp -All | ForEach-Object { Write-Host ("  {0}  SystemComponent={1}  Uninstall={2}" -f $_.PSChildName, $_.SystemComponent, $_.UninstallString) }

    # Активация: производитель подписывает черновик licenses.json
    & (Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe") sign-licenses --in (Join-Path $installFolder "licenses.json") --key (Join-Path $root "test\keys\vendor-test.key") --yes 1 | Out-Null
    Start-Sleep -Seconds 4
    try {
        $received = Get-Product $Port (Join-Path $installFolder "server.cer") (Join-Path $out "client.pfx") $password "Demo"
        $original = [System.IO.File]::ReadAllBytes((Join-Path $out "Demo.epf"))
        Check "product fetched over TLS equals payload" ([System.Linq.Enumerable]::SequenceEqual([byte[]]$received, [byte[]]$original))
    } catch { Check "product fetched over TLS" $false $_.Exception.Message }

    Write-Host ""
    Write-Host "=== setup.exe /uninstall /quiet ==="
    $p = Start-Process $setup -ArgumentList "/uninstall /quiet /log `"$(Join-Path $out 'bundle-uninstall.log')`"" -Wait -PassThru
    Check "setup.exe uninstall exit code 0" ($p.ExitCode -eq 0) ("code=" + $p.ExitCode)
    Start-Sleep -Seconds 1
    Check "service removed" (-not (Get-Service -Name $service -ErrorAction SilentlyContinue))
    Check "install folder removed" (-not (Test-Path $installFolder))
    Check "Programs and Features entries removed" (@(Arp -All).Count -eq 0)

    Write-Host ""
    Write-Host "=== setup.exe with UI ==="
    Add-Type -AssemblyName System.Drawing
    $src = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot "ui.ps1"))
    Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition ([regex]::Match($src, '(?s)Add-Type -ReferencedAssemblies System.Drawing @"(.*?)"@').Groups[1].Value)
    [Ui]::DpiAware()
    $title = "Установка CodeGuard License Server"
    # setup.exe пересоздаёт окно приветствия: окно ищется заново перед каждым нажатием, нажатие повторяется
    function ClickWhen([string]$marker, [string]$button, [int]$timeoutMs = 30000) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
            $h = [Ui]::FindWithText($title, $marker)
            if ($h -ne [IntPtr]::Zero -and [Ui]::Click($h, $button)) { return $true }
            Start-Sleep -Milliseconds 300
        }
        return $false
    }
    $p = Start-Process $setup -PassThru
    $welcome = [IntPtr]::Zero
    for ($i = 0; $i -lt 200 -and $welcome -eq [IntPtr]::Zero; $i++) { $welcome = [Ui]::FindWithText($title, "приветствует"); Start-Sleep -Milliseconds 150 }
    Check "setup.exe shows the MSI wizard" ($welcome -ne [IntPtr]::Zero)
    if ($welcome -ne [IntPtr]::Zero) {
        Start-Sleep -Milliseconds 1500
        $welcome = [Ui]::FindWithText($title, "приветствует")
        if ($welcome -ne [IntPtr]::Zero) { [Ui]::Screenshot($welcome, (Join-Path $out "bundle-ui.png")) }
        Check "cancel pressed" (ClickWhen "приветствует" "Отмена")
        Check "cancel confirmed" (ClickWhen "Действительно отменить" "Да")
        Check "wizard closed" (ClickWhen "прерван" "Готово")
    }
    Check "setup.exe exits after cancel" ($p.WaitForExit(30000))
    Check "nothing installed after cancel" (@(Arp).Count -eq 0 -and -not (Get-Service -Name $service -ErrorAction SilentlyContinue))
}
finally {
    Get-Process CodeGuardLicenseServerSetup -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    if (@(Arp -All).Count -gt 0) { Start-Process $setup -ArgumentList "/uninstall /quiet" -Wait | Out-Null }
    & sc.exe delete $service *>$null
    Remove-CgFirewallRules
    # Ключ сервера в TPM удаление оставляет — тест убирает его сам
    $setupExe = Join-Path $root "tools\CodeGuard.Setup\bin\Release\net10.0\win-x64\publish\CodeGuard.Setup.exe"
    if (Test-Path $setupExe) { & $setupExe remove --service-name $service --remove-cert 1 | Out-Null }
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "Bundle OK" -ForegroundColor Green
exit 0
