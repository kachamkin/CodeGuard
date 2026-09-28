# Обновление версии MSI не сбрасывает активацию. Требует прав администратора и TPM.
#   1. ставится версия 1.0.0, производитель подписывает licenses.json — продукт выдаётся;
#   2. ставится версия 1.0.1 (MajorUpgrade) — тот же ключ TPM, подписанные лицензии и продукты сохранены,
#      продукт выдаётся без новой подписи;
#   3. удаление; ключ TPM убирается тестом.
# Запускать после test\installer\run.ps1 (нужны тестовые ресурсы в out).
param([int]$Port = 19798)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$out = Join-Path $PSScriptRoot "out"
$installFolder = Join-Path ${env:ProgramFiles} "Andrey Kachamkin\CodeGuard License Server"
$service = "CodeGuardLicense"
$pack = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
$setupExe = Join-Path $root "tools\CodeGuard.Setup\bin\Release\net10.0\win-x64\publish\CodeGuard.Setup.exe"
$builtMsi = Join-Path $root "tools\CodeGuard.Installer\bin\Release\CodeGuardLicenseServer.msi"
$fail = 0
function Check($n, $c, $d = "") { if ($c) { Write-Host "[ OK ] $n $d" } else { Write-Host "[FAIL] $n $d" -ForegroundColor Red; $script:fail++ } }
function Served {
    for ($i = 0; $i -lt 20; $i++) {
        try { return ,(Get-Product $Port (Join-Path $installFolder "server.cer") (Join-Path $out "client.pfx") $password "Demo") }
        catch { $last = $_.Exception.Message; Start-Sleep -Milliseconds 500 }
    }
    return $last
}

. (Join-Path $PSScriptRoot "..\setup\tls-client.ps1")
. (Join-Path $PSScriptRoot "firewall.ps1")
Remove-CgFirewallRules
foreach ($need in "client.cer", "client.pfx", "run-state.json", "Demo.epf") {
    if (-not (Test-Path (Join-Path $out $need))) { throw "Сначала выполните test\installer\run.ps1 (нет $need)" }
}
$password = (Get-Content (Join-Path $out "run-state.json") -Raw | ConvertFrom-Json).client
$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if ((Test-Path $vsInstaller) -and (($env:PATH -split ";") -notcontains $vsInstaller)) { $env:PATH = "$vsInstaller;$env:PATH" }

$v1 = Join-Path $out "CodeGuardLicenseServer-1.0.0.msi"
$v2 = Join-Path $out "CodeGuardLicenseServer-1.0.1.msi"
try {
    Write-Host "Building MSI 1.0.0 and 1.0.1..."
    # --no-incremental: смена ProductVersion не входит во входы инкрементальной сборки WiX
    dotnet build (Join-Path $root "tools\CodeGuard.Installer") -c Release -nologo -v q --no-incremental "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" "-p:ProductVersion=1.0.0.0" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "build 1.0.0 failed" }
    Copy-Item $builtMsi $v1 -Force
    dotnet build (Join-Path $root "tools\CodeGuard.Installer") -c Release -nologo -v q --no-incremental "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" "-p:SkipDependencies=true" "-p:ProductVersion=1.0.1.0" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "build 1.0.1 failed" }
    Copy-Item $builtMsi $v2 -Force

    function MsiVersion([string]$path) {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $db = $installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $installer, @($path, 0))
        $view = $db.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $db, @("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductVersion'"))
        $view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null) | Out-Null
        $record = $view.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $view, $null)
        $value = $record.GetType().InvokeMember("StringData", "GetProperty", $null, $record, @(1))
        $view.GetType().InvokeMember("Close", "InvokeMethod", $null, $view, $null) | Out-Null
        [System.Runtime.InteropServices.Marshal]::ReleaseComObject($db) | Out-Null
        return $value
    }
    Check "built MSI versions are 1.0.0.0 and 1.0.1.0" ((MsiVersion $v1) -eq "1.0.0.0" -and (MsiVersion $v2) -eq "1.0.1.0") ("$(MsiVersion $v1) / $(MsiVersion $v2)")

    & $setupExe remove --service-name $service --remove-cert 1 | Out-Null   # чистый старт
    $props = "CG_PAYLOAD=`"$(Join-Path $out 'Demo.epf')`" CG_PRODUCT=`"Demo`" CG_CLIENTCER=`"$(Join-Path $out 'client.cer')`" CG_LICENSEDTO=`"Upgrade Test`" CG_PORT=`"$Port`" CG_BINDANY=`"1`""

    Write-Host "=== install 1.0.0 + activation ==="
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$v1`" /qn $props" -Wait -PassThru
    Check "1.0.0 installed" ($p.ExitCode -eq 0) ("code=" + $p.ExitCode)
    & $pack sign-licenses --in (Join-Path $installFolder "licenses.json") --key (Join-Path $root "test\keys\vendor-test.key") --yes 1 | Out-Null
    $r = Served
    Check "1.0.0 activated: product served" ($r -is [byte[]]) "$(if ($r -isnot [byte[]]) { $r })"
    $thumb = (Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=CodeGuard License Server" } | Select-Object -First 1).Thumbprint
    $sig = [System.IO.File]::ReadAllText((Join-Path $installFolder "licenses.sig"))

    Write-Host ""
    Write-Host "=== upgrade to 1.0.1 ==="
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$v2`" /qn /l*v `"$(Join-Path $out 'msi-upgrade.log')`" $props" -Wait -PassThru
    Check "1.0.1 installed over 1.0.0" ($p.ExitCode -eq 0) ("code=" + $p.ExitCode)
    $versions = @(Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -eq "CodeGuard License Server" } | ForEach-Object { $_.DisplayVersion })
    Check "only 1.0.1 registered" ($versions.Count -eq 1 -and $versions[0] -eq "1.0.1.0") ($versions -join ",")
    $certs = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=CodeGuard License Server" })
    Check "same TPM key / certificate after upgrade" ($certs.Count -eq 1 -and $certs[0].Thumbprint -eq $thumb)
    Check "signed licenses kept (same signature)" ((Test-Path (Join-Path $installFolder "licenses.sig")) -and [System.IO.File]::ReadAllText((Join-Path $installFolder "licenses.sig")) -eq $sig)
    $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
    Check "service running after upgrade" ($svc -and $svc.Status -eq "Running")
    $r = Served
    Check "still activated after upgrade: product served without new signature" ($r -is [byte[]]) "$(if ($r -isnot [byte[]]) { $r })"
    # Крупное обновление удаляет старую версию — правило брандмауэра новой версии должно остаться
    Check "firewall rule kept after upgrade" (@(Get-CgFirewallRules).Count -eq 1) "count=$(@(Get-CgFirewallRules).Count)"

    Write-Host ""
    Write-Host "=== uninstall ==="
    $p = Start-Process msiexec.exe -ArgumentList "/x `"$v2`" /qn" -Wait -PassThru
    Check "uninstalled" ($p.ExitCode -eq 0) ("code=" + $p.ExitCode)
    Check "install folder removed" (-not (Test-Path $installFolder))
    Check "firewall rule removed" (@(Get-CgFirewallRules).Count -eq 0)
}
finally {
    & sc.exe delete $service *>$null
    Remove-CgFirewallRules
    if (Test-Path $setupExe) { & $setupExe remove --service-name $service --remove-cert 1 | Out-Null }
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "Upgrade keeps activation OK" -ForegroundColor Green
exit 0
