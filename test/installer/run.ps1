# Тихая установка/удаление MSI инсталлятора сервера лицензий. Требует прав администратора.
#   1. собирается MSI (после публикации сервера, помощника и компоненты);
#   2. msiexec /qn ставит продукт с тестовыми ресурсами (создать сертификат, зашифровать нагрузку, лицензия);
#   3. проверяются файлы, служба, выдача продукта клиенту по взаимному TLS;
#   4. msiexec /x удаляет продукт; проверяется, что служба и файлы убраны.
param(
    [int]$Port = 19795,
    [string]$Service = "CodeGuardLicense"
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$out = Join-Path $PSScriptRoot "out"
$installFolder = Join-Path ${env:ProgramFiles} "Andrey Kachamkin\CodeGuard License Server"
$clientSubject = "CN=CodeGuard Installer Test"
# Пароль клиентского PFX — случайный на каждый прогон (литералов паролей в репозитории нет); сохраняется в out\run-state.json
# для upgrade.ps1 / bundle.ps1 / ui.ps1, которые работают с тем же client.pfx
$password = [guid]::NewGuid().ToString("N")
$fail = 0
function Check($n, $c, $d = "") { if ($c) { Write-Host "[ OK ] $n $d" } else { Write-Host "[FAIL] $n $d" -ForegroundColor Red; $script:fail++ } }
function Remove-TestCerts {
    $c = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -in @($clientSubject, "CN=CodeGuard License Server") })
    foreach ($cert in $c) { Remove-Item $cert.PSPath -Force -ErrorAction SilentlyContinue }
}

. (Join-Path $PSScriptRoot "..\setup\tls-client.ps1")
. (Join-Path $PSScriptRoot "firewall.ps1")

$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if ((Test-Path $vsInstaller) -and (($env:PATH -split ";") -notcontains $vsInstaller)) { $env:PATH = "$vsInstaller;$env:PATH" }

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $out | Out-Null
@{ client = $password } | ConvertTo-Json | Set-Content -Path (Join-Path $out "run-state.json") -Encoding ASCII
$log = Join-Path $out "msi-install.log"

try {
    Remove-TestCerts
    & sc.exe delete $Service *>$null
    Remove-CgFirewallRules

    Write-Host "Building MSI (publishes server, setup helper and component itself)..."
    dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
    dotnet build (Join-Path $root "tools\CodeGuard.Installer") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "installer build failed" }
    $msi = Join-Path $root "tools\CodeGuard.Installer\bin\Release\CodeGuardLicenseServer.msi"
    $pack = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
    # Чистый старт: ключ сервера в TPM от прошлых прогонов
    & (Join-Path $root "tools\CodeGuard.Setup\bin\Release\net10.0\win-x64\publish\CodeGuard.Setup.exe") remove --service-name $Service --remove-cert 1 | Out-Null

    # Тестовые ресурсы: клиентский сертификат и полезная нагрузка
    & $pack newcert --out (Join-Path $out "client") --usage client --subject $clientSubject --password $password | Out-Null
    $payload = Join-Path $out "Demo.epf"
    $original = [System.Text.Encoding]::UTF8.GetBytes("installer demo payload " + [guid]::NewGuid())
    [System.IO.File]::WriteAllBytes($payload, $original)

    Write-Host "=== msiexec /i (silent) ==="
    # Значения со пробелами — в кавычках: PROP="value"
    $props = [ordered]@{
        CG_SUBJECT = "CN=CodeGuard License Server"
        CG_PAYLOAD = $payload; CG_PRODUCT = "Demo"; CG_CLIENTCER = (Join-Path $out "client.cer")
        CG_LICENSEDTO = "Installer Test"; CG_MAXCONN = "2"; CG_PORT = "$Port"; CG_BINDANY = "1"; CG_FWREMOTE = "LocalSubnet"
    }
    $cmd = "/i `"$msi`" /qn /l*v `"$log`" " + (($props.GetEnumerator() | ForEach-Object { "$($_.Key)=`"$($_.Value)`"" }) -join " ")
    $p = Start-Process msiexec.exe -ArgumentList $cmd -Wait -PassThru
    Check "install exit code 0" ($p.ExitCode -eq 0) ("code=" + $p.ExitCode)

    Check "server exe installed" (Test-Path (Join-Path $installFolder "CodeGuard.LicenseServer.exe"))
    Test-CgFirewallRule $Port (Join-Path $installFolder "CodeGuard.LicenseServer.exe") $Service "LocalSubnet"
    Check "component zip installed" (Test-Path (Join-Path $installFolder "CodeGuard.zip"))
    Check "server.cer generated" (Test-Path (Join-Path $installFolder "server.cer"))
    Check "product encrypted" (Test-Path (Join-Path $installFolder "products\Demo.cgp"))
    $svc = Get-Service -Name $Service -ErrorAction SilentlyContinue
    Check "service running" ($svc -and $svc.Status -eq "Running") ("status=" + $svc.Status)
    $setupLog = Join-Path $env:ProgramData "CodeGuard\setup.log"
    Check "setup.log written to ProgramData" ((Test-Path $setupLog) -and (Get-Content $setupLog -Raw -Encoding UTF8) -match "Служба $Service запущена")
    Check "no server.pfx: key lives in TPM" (-not (Test-Path (Join-Path $installFolder "server.pfx")))
    $activation = Join-Path $installFolder "activation.txt"
    Check "activation.txt with server KeyId" ((Test-Path $activation) -and (Get-Content $activation -Raw) -match "KeyId сервера:\s+[0-9A-F]{64}")

    try { $x = Get-Product $Port (Join-Path $installFolder "server.cer") (Join-Path $out "client.pfx") $password "Demo"; $r = "served" } catch { $r = $_.Exception.Message }
    Check "not activated before vendor signature" ($r -match "не активирован") "$r"

    # Производитель подписывает черновик (serverKeyId в нём уже вписан установкой)
    & $pack sign-licenses --in (Join-Path $installFolder "licenses.json") --key (Join-Path $root "test\keys\vendor-test.key") --yes 1 | Out-Null
    Check "vendor signed licenses.json" ($LASTEXITCODE -eq 0)
    $received = $null
    for ($i = 0; $i -lt 20 -and $null -eq $received; $i++) {
        try { $received = Get-Product $Port (Join-Path $installFolder "server.cer") (Join-Path $out "client.pfx") $password "Demo" } catch { Start-Sleep -Milliseconds 500 }
    }
    Check "activated: product fetched over TLS equals payload" ($null -ne $received -and [System.Linq.Enumerable]::SequenceEqual([byte[]]$received, [byte[]]$original))

    Write-Host ""
    Write-Host "=== msiexec /x (silent) ==="
    $p = Start-Process msiexec.exe -ArgumentList @("/x", "`"$msi`"", "/qn", "/l*v", "`"$(Join-Path $out 'msi-uninstall.log')`"") -Wait -PassThru
    Check "uninstall exit code 0" ($p.ExitCode -eq 0) ("code=" + $p.ExitCode)
    Start-Sleep -Seconds 1
    Check "service removed" (-not (Get-Service -Name $Service -ErrorAction SilentlyContinue))
    Check "firewall rule removed" (@(Get-CgFirewallRules).Count -eq 0)
    Check "install folder removed (data purged)" (-not (Test-Path $installFolder))
    Check "TPM key and server cert kept for reinstall" (@(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=CodeGuard License Server" }).Count -eq 1)

    Write-Host ""
    if ($fail -gt 0) { Write-Host "$fail check(s) failed (лог: $log)" -ForegroundColor Red; exit 1 }
    Write-Host "Installer OK" -ForegroundColor Green
    exit 0
}
finally {
    & sc.exe delete $Service *>$null
    Remove-CgFirewallRules
    # Ключ сервера в TPM удаление MSI оставляет — тест убирает его сам
    $setupExe = Join-Path $root "tools\CodeGuard.Setup\bin\Release\net10.0\win-x64\publish\CodeGuard.Setup.exe"
    if (Test-Path $setupExe) { & $setupExe remove --service-name $Service --remove-cert 1 | Out-Null }
    Remove-TestCerts
}
