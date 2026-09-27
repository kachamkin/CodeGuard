# Проверка помощника установки CodeGuard.Setup (без MSI): ключ сервера в TPM + лицензии, подписанные производителем.
# Требует прав администратора и TPM 2.0. Ключ в TPM создаётся под отдельным тестовым именем и удаляется в конце.
#   1. provision: ключ в TPM (неэкспортируемый), сертификат в LocalMachine\My, продукт, черновик licenses.json;
#   2. служба работает, но не активирована — продукт не выдаётся;
#   3. sign-licenses ключом производителя (test\keys\vendor-test.key) — служба подхватывает подпись на ходу, продукт выдаётся;
#   4. правка licenses.json после подписи (поднять лимит) — сервер перестаёт выдавать;
#   5. повторный provision на той же машине — тот же ключ и сертификат, подписанный файл сохранён;
#   6. remove --purge --remove-cert: служба, данные, сертификат и ключ TPM удалены.
param(
    [int]$Port = 19790,
    [string]$ServiceName = "CodeGuardLicenseTest",
    [string]$KeyName = "CodeGuard Setup Test"
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$out = Join-Path $PSScriptRoot "out"
$install = Join-Path $out "install"
$subject = "CN=CodeGuard Setup Test"
$serverSubject = "CN=CodeGuard Setup Test Server"
# Пароли тестовых PFX — случайные на каждый прогон: литералов паролей в репозитории нет
$password = [guid]::NewGuid().ToString("N")
$secondPassword = [guid]::NewGuid().ToString("N")
$vendorKey = Join-Path $root "test\keys\vendor-test.key"
$fail = 0
function Check($name, $cond, $details = "") {
    if ($cond) { Write-Host "[ OK ] $name $details" } else { Write-Host "[FAIL] $name $details" -ForegroundColor Red; $script:fail++ }
}
function Remove-TestCerts {
    $c = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -in @($subject, $serverSubject) })
    foreach ($cert in $c) { Remove-Item $cert.PSPath -Force -ErrorAction SilentlyContinue }
}
# Ответ сервера на GET: содержимое или текст отказа
function Try-Product {
    try { return ,(Get-Product $Port (Join-Path $install "server.cer") (Join-Path $out "client.pfx") $password "Secret") }
    catch { return $_.Exception.Message }
}
function Wait-Answer([scriptblock]$ok, [int]$seconds = 10) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    do { $r = Try-Product; if (& $ok $r) { return ,$r }; Start-Sleep -Milliseconds 500 } while ($sw.Elapsed.TotalSeconds -lt $seconds)
    return ,$r
}

. (Join-Path $PSScriptRoot "tls-client.ps1")

$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if ((Test-Path $vsInstaller) -and (($env:PATH -split ";") -notcontains $vsInstaller)) { $env:PATH = "$vsInstaller;$env:PATH" }

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $install | Out-Null

$setupExe = Join-Path $root "tools\CodeGuard.Setup\bin\Release\net10.0\win-x64\publish\CodeGuard.Setup.exe"
try {
    Remove-TestCerts
    & sc.exe delete $ServiceName *>$null

    Write-Host "Publishing server, packer, setup..."
    dotnet publish (Join-Path $root "tools\CodeGuard.LicenseServer") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "server publish failed" }
    dotnet publish (Join-Path $root "tools\CodeGuard.Setup") -c Release -nologo -v q "-p:SkipSigning=true" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "setup publish failed" }
    dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "pack build failed" }

    $pack = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
    & $setupExe remove --service-name $ServiceName --key-name $KeyName --remove-cert 1 | Out-Null   # остатки прошлых прогонов

    # Имитируем то, что кладёт MSI в каталог установки
    Copy-Item (Join-Path $root "tools\CodeGuard.LicenseServer\bin\Release\net10.0\win-x64\publish\CodeGuard.LicenseServer.exe") $install

    & $pack newcert --out (Join-Path $out "client") --usage client --subject $subject --password $password | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "newcert client failed" }
    $payload = Join-Path $out "Secret.epf"
    $original = [System.Text.Encoding]::UTF8.GetBytes("payload " + [guid]::NewGuid())
    [System.IO.File]::WriteAllBytes($payload, $original)

    $provisionArgs = @("provision", "--install-dir", $install, "--key-name", $KeyName, "--subject", $serverSubject,
        "--payload", $payload, "--product", "Secret", "--client-cer", (Join-Path $out "client.cer"),
        "--licensed-to", "Setup Test", "--max-connections", "3", "--port", "$Port", "--bind-any", "0", "--service-name", $ServiceName)

    Write-Host "=== provision (TPM) ==="
    & $setupExe @provisionArgs | Out-Null
    Check "provision exit code 0" ($LASTEXITCODE -eq 0)
    Check "server.cer created, no PFX backup" ((Test-Path (Join-Path $install "server.cer")) -and -not (Test-Path (Join-Path $install "server.pfx")))
    Check "activation.txt written" (Test-Path (Join-Path $install "activation.txt"))
    $machineCert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $serverSubject } | Select-Object -First 1
    Check "server cert in LocalMachine\My" ($null -ne $machineCert)
    # KeyId сервера (им же именуется файл состояния) — из activation.txt, как его вычислил установщик
    $serverKeyId = ([regex]::Match((Get-Content (Join-Path $install "activation.txt") -Raw), 'KeyId сервера:\s+([0-9A-F]+)')).Groups[1].Value
    $provider = & certutil -store My $machineCert.Thumbprint 2>$null | Select-String "Provider|Поставщик" | ForEach-Object { $_.Line.Trim() }
    Check "server key lives in TPM (Platform Crypto Provider)" (($provider -join " ") -match "Platform Crypto Provider") ($provider -join "; ")
    $exportable = $true
    try { $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($machineCert); [void]$rsa.ExportParameters($true) } catch { $exportable = $false }
    Check "server key is not exportable" (-not $exportable)
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    Check "service running" ($svc -and $svc.Status -eq "Running")
    $startName = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").StartName
    Check "service runs under a virtual account, not LocalSystem" ($startName -eq "NT SERVICE\$ServiceName") "$startName"

    $r = Try-Product
    Check "not activated: product is not served" ($r -is [string] -and $r -match "не активирован") "$r"

    Write-Host ""
    Write-Host "=== vendor signs licenses.json ==="
    & $pack sign-licenses --in (Join-Path $install "licenses.json") --key $vendorKey --yes 1 | Out-Null
    Check "sign-licenses exit code 0" ($LASTEXITCODE -eq 0)
    $r = Wait-Answer { param($x) $x -is [byte[]] }
    Check "activated: product served, equals payload" ($r -is [byte[]] -and [System.Linq.Enumerable]::SequenceEqual([byte[]]$r, [byte[]]$original))

    Write-Host ""
    Write-Host "=== tamper: raise maxConnections after signing ==="
    $licPath = Join-Path $install "licenses.json"
    $signed = [System.IO.File]::ReadAllBytes($licPath)
    [System.IO.File]::WriteAllText($licPath, ([System.Text.Encoding]::UTF8.GetString($signed) -replace '"maxConnections": 3', '"maxConnections": 300'), (New-Object System.Text.UTF8Encoding($false)))
    $r = Wait-Answer { param($x) $x -is [string] -and $x -match "не активирован" }
    Check "tampered file: product not served" ($r -is [string] -and $r -match "не активирован") "$r"
    [System.IO.File]::WriteAllBytes($licPath, $signed)
    $r = Wait-Answer { param($x) $x -is [byte[]] } 20
    Check "original signed file restored: served again" ($r -is [byte[]]) "$(if ($r -isnot [byte[]]) { $r })"

    Write-Host ""
    Write-Host "=== rollback: replay an older signed licenses file ==="
    # Черновик подписан как версия 1. Сохраняем эту подписанную версию, затем выпускаем версию 2 и пытаемся
    # вернуть версию 1 — сервер (по устойчивому подписанному состоянию) должен отвергнуть откат.
    $sigPath = Join-Path $install "licenses.sig"
    $v1lic = [System.IO.File]::ReadAllBytes($licPath); $v1sig = [System.IO.File]::ReadAllBytes($sigPath)
    & $pack sign-licenses --in $licPath --key $vendorKey --version 2 --yes 1 | Out-Null
    Check "signed version 2" (((Get-Content $licPath -Raw) -match '"version": 2') -and $LASTEXITCODE -eq 0)
    $r = Wait-Answer { param($x) $x -is [byte[]] } 20
    Check "version 2 served" ($r -is [byte[]]) "$(if ($r -isnot [byte[]]) { $r })"
    # Дать серверу гарантированно перечитать и зафиксировать версию 2 (иначе откат ниже подменит файл раньше свипа)
    $stateFile = Join-Path $env:ProgramData ("CodeGuard\state\" + $serverKeyId + ".state")
    for ($i = 0; $i -lt 20 -and -not ((Test-Path $stateFile) -and ([System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($stateFile)) -match "version=2")); $i++) { Start-Sleep -Milliseconds 500 }
    Check "server persisted version 2" ((Test-Path $stateFile) -and ([System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($stateFile)) -match "version=2"))
    [System.IO.File]::WriteAllBytes($licPath, $v1lic); [System.IO.File]::WriteAllBytes($sigPath, $v1sig)  # откат к версии 1
    $r = Wait-Answer { param($x) $x -is [string] -and $x -match "не активирован" } 20
    Check "rollback to version 1 refused" ($r -is [string] -and $r -match "не активирован") "$(if ($r -isnot [string]) { 'served (byte[])' } else { $r })"
    & $pack sign-licenses --in $licPath --key $vendorKey --version 2 --yes 1 | Out-Null   # вернуть версию 2
    $r = Wait-Answer { param($x) $x -is [byte[]] } 20
    Check "reissued version 2 served again" ($r -is [byte[]]) "$(if ($r -isnot [byte[]]) { $r })"

    Write-Host ""
    Write-Host "=== second instance on the same machine (same TPM key) ==="
    # Один ключ сервера — один экземпляр: иначе каждый экземпляр вёл бы свой учёт и лимит подключений удваивался бы
    $exe = Join-Path $install "CodeGuard.LicenseServer.exe"
    $serverArgs = @("--cert-thumbprint", $machineCert.Thumbprint, "--licenses", "`"$(Join-Path $install 'licenses.json')`"",
        "--products", "`"$(Join-Path $install 'products')`"")
    function Try-SecondInstance([string]$path, [int]$port, [string]$name) {
        $log = Join-Path $out "second-$name.log"
        $p = Start-Process -FilePath $path -ArgumentList ($serverArgs + @("--port", "$port")) -PassThru -NoNewWindow `
            -RedirectStandardOutput $log -RedirectStandardError "$log.err"
        $null = $p.Handle   # PowerShell 5.1: без обращения к Handle ExitCode после выхода бывает пустым
        $exited = $p.WaitForExit(15000)
        if (-not $exited) { Stop-Process -Id $p.Id -Force }
        $code = if ($exited) { $p.ExitCode } else { $null }
        $text = (Get-Content $log, "$log.err" -Raw -Encoding UTF8 -ErrorAction SilentlyContinue) -join ""
        Check "$name refused to start" ($exited -and $null -ne $code -and $code -ne 0 -and $text -match "уже работает сервер лицензий с этим ключом") ("exit=" + $(if ($exited) { $code } else { "still running" }))
    }
    Try-SecondInstance $exe ($Port + 2) "same exe, other port"
    $copyExe = Join-Path $install "CodeGuard.LicenseServer.copy.exe"
    Copy-Item $exe $copyExe
    Try-SecondInstance $copyExe ($Port + 3) "copy of exe in the same folder"
    $copyDir = Join-Path $out "copied-folder"
    Copy-Item $install $copyDir -Recurse
    Try-SecondInstance (Join-Path $copyDir "CodeGuard.LicenseServer.exe") ($Port + 4) "copy of the whole folder"

    # Вторая служба из копии каталога (запускается под SYSTEM, как и настоящая)
    $second = "CodeGuardLicenseTest2"
    & sc.exe delete $second *>$null
    $bin = "`"$(Join-Path $copyDir 'CodeGuard.LicenseServer.exe')`" --cert-thumbprint $($machineCert.Thumbprint) --licenses `"$(Join-Path $copyDir 'licenses.json')`" --products `"$(Join-Path $copyDir 'products')`" --port $($Port + 5)"
    & sc.exe create $second binPath= $bin start= demand | Out-Null
    & sc.exe start $second *>$null
    Start-Sleep -Seconds 4
    $svc2 = Get-Service -Name $second -ErrorAction SilentlyContinue
    Check "second service from the copied folder does not stay running" ($svc2 -and $svc2.Status -eq "Stopped") ("status=" + $svc2.Status)
    & sc.exe delete $second *>$null

    $r = Wait-Answer { param($x) $x -is [byte[]] }
    Check "original service still serves" ($r -is [byte[]])

    # Блокировка держится только пока работает экземпляр: после остановки службы копия запускается
    Stop-Service -Name $ServiceName
    $p = Start-Process -FilePath $copyExe -ArgumentList ($serverArgs + @("--port", "$($Port + 6)")) -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $out "copy-alone.log") -RedirectStandardError (Join-Path $out "copy-alone.err")
    $listening = $false
    for ($i = 0; $i -lt 20 -and -not $listening; $i++) {
        Start-Sleep -Milliseconds 500
        $listening = Test-NetConnection -ComputerName 127.0.0.1 -Port ($Port + 6) -InformationLevel Quiet -WarningAction SilentlyContinue
    }
    Check "with the service stopped, a single copy starts (lock is not permanent)" ($listening -and -not $p.HasExited)
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; $p.WaitForExit(5000) | Out-Null }
    Start-Service -Name $ServiceName
    $r = Wait-Answer { param($x) $x -is [byte[]] }
    Check "service restarted after the copy exited" ($r -is [byte[]])
    [System.IO.File]::Delete($copyExe)

    Write-Host ""
    Write-Host "=== provision again on the same machine ==="
    $thumbBefore = $machineCert.Thumbprint
    & $setupExe @provisionArgs | Out-Null
    Check "second provision exit code 0" ($LASTEXITCODE -eq 0)
    $certs = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $serverSubject })
    Check "same TPM key and certificate reused" ($certs.Count -eq 1 -and $certs[0].Thumbprint -eq $thumbBefore)
    Check "signed licenses kept" (Test-Path (Join-Path $install "licenses.sig"))
    $r = Wait-Answer { param($x) $x -is [byte[]] }
    Check "product served after reinstall without new signature" ($r -is [byte[]])

    Write-Host ""
    Write-Host "=== second server from a copy of the install folder ==="
    # Всё, что можно скопировать: продукты, подписанные лицензии, server.cer. Ключа TPM в копии нет —
    # второму серверу остаётся только свой ключ (здесь программный), и он ничего не выдаёт.
    $copy = Join-Path $out "copy"
    New-Item -ItemType Directory -Force -Path $copy | Out-Null
    Copy-Item (Join-Path $install "licenses.json"), (Join-Path $install "licenses.sig"), (Join-Path $install "server.cer") $copy
    Copy-Item (Join-Path $install "products") $copy -Recurse
    & $pack newcert --out (Join-Path $out "second") --usage server --subject "CN=Second Server" --password $secondPassword | Out-Null
    $secondPort = $Port + 1
    $second = Start-Process -FilePath (Join-Path $install "CodeGuard.LicenseServer.exe") -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $out "second.log") -ArgumentList @("--cert", "`"$(Join-Path $out 'second.pfx')`"", "--cert-password", $secondPassword,
        "--licenses", "`"$(Join-Path $copy 'licenses.json')`"", "--products", "`"$(Join-Path $copy 'products')`"", "--port", "$secondPort", "--state", "`"$(Join-Path $out 'state-copy')`"")
    try {
        Start-Sleep -Seconds 2
        try { $x = Get-Product $secondPort (Join-Path $out "second.cer") (Join-Path $out "client.pfx") $password "Secret"; $r = "served" } catch { $r = $_.Exception.Message }
        Check "second server with copied files: not activated (licenses bound to the TPM key)" ($r -match "не активирован") "$r"
        try { $x = Get-Product $secondPort (Join-Path $install "server.cer") (Join-Path $out "client.pfx") $password "Secret"; $r = "served" } catch { $r = $_.Exception.Message }
        Check "clients pinned to the original server.cer reject the second server" ($r -match "remote certificate|удалённ|RemoteCertificateValidationCallback") "$r"
        $log2 = Get-Content (Join-Path $out "second.log") -Raw -Encoding UTF8
        Check "second server log explains: issued for another server" ($log2 -match "другого сервера")
    }
    finally {
        if (-not $second.HasExited) { Stop-Process -Id $second.Id -Force }
    }

    Write-Host ""
    Write-Host "=== remove --purge --remove-cert ==="
    & $setupExe remove --install-dir $install --service-name $ServiceName --key-name $KeyName --purge 1 --remove-cert 1 | Out-Null
    Check "remove exit code 0" ($LASTEXITCODE -eq 0)
    Start-Sleep -Seconds 1
    Check "service deleted" (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue))
    Check "server cert removed from store" (@(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $serverSubject }).Count -eq 0)
    Check "data purged" (-not (Test-Path (Join-Path $install "licenses.json")) -and -not (Test-Path (Join-Path $install "products")))
    $keyGone = $true
    try { $keyGone = -not [System.Security.Cryptography.CngKey]::Exists($KeyName, (New-Object System.Security.Cryptography.CngProvider("Microsoft Platform Crypto Provider")), [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey) } catch { }
    Check "TPM key deleted" $keyGone

    Write-Host ""
    if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
    Write-Host "Setup helper (TPM + signed licenses) OK" -ForegroundColor Green
    exit 0
}
finally {
    & sc.exe delete $ServiceName *>$null
    if (Test-Path $setupExe) { & $setupExe remove --service-name $ServiceName --key-name $KeyName --remove-cert 1 | Out-Null }
    Remove-TestCerts
}
