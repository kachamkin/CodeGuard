# Ключ производителя в хранилище Windows: PFX → импорт неэкспортируемым → подпись лицензий по отпечатку.
#   1. newvendorkey --format pfx: vendor.pfx (резервная копия под паролем) + vendor.pub;
#   2. импорт в CurrentUser\My без права экспорта — ключ из хранилища выгрузить нельзя;
#   3. sign-licenses --key-thumbprint; verify-licenses принимает подпись открытым ключом vendor.pub;
#   4. подпись из PFX и из PEM (test\keys\vendor-test.key) тоже проверяются; изменённый файл, чужой сервер и
#      чужой ключ — отвергаются. Импортированный сертификат и его ключ удаляются после прогона.
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$out = Join-Path $PSScriptRoot "out"
$pack = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
$password = [guid]::NewGuid().ToString("N")   # случайный на каждый прогон: литералов паролей в репозитории нет
$serverKeyId = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90"
$fail = 0
function Check($n, $c, $d = "") { if ($c) { Write-Host "[ OK ] $n $d" } else { Write-Host "[FAIL] $n $d" -ForegroundColor Red; $script:fail++ } }
function New-Licenses([string]$path) {
    $json = '{ "licenses": [ { "keyId": "CC01", "licensedTo": "Vendor Test", "expires": "2030-01-01", "maxConnections": 3, "products": [ "Secret" ] } ] }'
    [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::Delete([System.IO.Path]::ChangeExtension($path, ".sig"))
}

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory $out | Out-Null
dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
if ($LASTEXITCODE -ne 0) { throw "pack build failed" }

$thumb = $null
try {
    Write-Host "=== newvendorkey --format pfx ==="
    $nk = & $pack newvendorkey --out (Join-Path $out "vendor") --format pfx --password $password
    Check "PFX and public key created" ((Test-Path (Join-Path $out "vendor.pfx")) -and (Test-Path (Join-Path $out "vendor.pub")) -and -not (Test-Path (Join-Path $out "vendor.key")))
    $thumb = ([regex]::Match(($nk -join "`n"), 'Отпечаток сертификата:\s+([0-9A-F]{40})')).Groups[1].Value
    Check "thumbprint printed" ($thumb.Length -eq 40) $thumb

    Write-Host "=== import into CurrentUser\My (non-exportable) ==="
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    Import-PfxCertificate -FilePath (Join-Path $out "vendor.pfx") -CertStoreLocation Cert:\CurrentUser\My -Password $secure | Out-Null
    Check "certificate in store with private key" ((Get-Item "Cert:\CurrentUser\My\$thumb").HasPrivateKey)
    $exported = $true
    try { Export-PfxCertificate -Cert "Cert:\CurrentUser\My\$thumb" -FilePath (Join-Path $out "reexport.pfx") -Password $secure | Out-Null } catch { $exported = $false }
    Check "key cannot be exported from the store" (-not $exported)

    Write-Host "=== sign by thumbprint, verify with vendor.pub ==="
    $lic = Join-Path $out "licenses.json"
    New-Licenses $lic
    $signOut = & $pack sign-licenses --in $lic --key-thumbprint $thumb --server-keyid $serverKeyId --yes 1
    Check "sign-licenses --key-thumbprint exit 0" ($LASTEXITCODE -eq 0)
    Check "key source shown as store" (($signOut -join "`n") -match "хранилище CurrentUser\\My")
    & $pack verify-licenses --in $lic --pub (Join-Path $out "vendor.pub") --server-keyid $serverKeyId | Out-Null
    Check "verify-licenses accepts store signature" ($LASTEXITCODE -eq 0)
    & $pack verify-licenses --in $lic --pub (Join-Path $out "vendor.pub") --server-keyid "FFFF" | Out-Null
    Check "verify-licenses rejects other server" ($LASTEXITCODE -eq 1)
    & $pack verify-licenses --in $lic --pub (Join-Path $root "test\keys\vendor-test.pub") | Out-Null
    Check "verify-licenses rejects other vendor key" ($LASTEXITCODE -eq 1)
    [System.IO.File]::WriteAllText($lic, ([System.IO.File]::ReadAllText($lic) -replace '"maxConnections": 3', '"maxConnections": 300'))
    & $pack verify-licenses --in $lic --pub (Join-Path $out "vendor.pub") | Out-Null
    Check "verify-licenses rejects file edited after signing" ($LASTEXITCODE -eq 1)

    Write-Host "=== sign with PFX file and with PEM ==="
    New-Licenses $lic
    & $pack sign-licenses --in $lic --key (Join-Path $out "vendor.pfx") --password $password --server-keyid $serverKeyId --yes 1 | Out-Null
    & $pack verify-licenses --in $lic --pub (Join-Path $out "vendor.pub") --server-keyid $serverKeyId | Out-Null
    Check "PFX signature verifies" ($LASTEXITCODE -eq 0)
    New-Licenses $lic
    & $pack sign-licenses --in $lic --key (Join-Path $root "test\keys\vendor-test.key") --server-keyid $serverKeyId --yes 1 | Out-Null
    & $pack verify-licenses --in $lic --pub (Join-Path $root "test\keys\vendor-test.pub") --server-keyid $serverKeyId | Out-Null
    Check "PEM signature verifies" ($LASTEXITCODE -eq 0)

    Write-Host "=== errors ==="
    # Сообщение об ошибке упаковщик пишет в stderr — в PowerShell 5.1 при Stop это было бы исключением
    $ErrorActionPreference = "Continue"
    $msg = & $pack sign-licenses --in $lic --key-thumbprint "0000000000000000000000000000000000000000" --server-keyid $serverKeyId --yes 1 2>&1
    Check "unknown thumbprint rejected" ($LASTEXITCODE -ne 0) (($msg | Select-Object -Last 1) -as [string])
    $msg = & $pack sign-licenses --in $lic --key (Join-Path $root "test\keys\vendor-test.key") --key-thumbprint $thumb --yes 1 2>&1
    Check "--key together with --key-thumbprint rejected" ($LASTEXITCODE -ne 0) (($msg | Select-Object -Last 1) -as [string])
    $ErrorActionPreference = "Stop"
}
finally {
    if ($thumb -and (Test-Path "Cert:\CurrentUser\My\$thumb")) { Remove-Item "Cert:\CurrentUser\My\$thumb" -DeleteKey -ErrorAction SilentlyContinue }
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "Vendor key in Windows store OK" -ForegroundColor Green
exit 0
