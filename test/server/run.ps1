# Проверки сервера лицензий на уровне протокола (консольный сервер, сертификат из PFX — без TPM):
#   1. срок клиентского сертификата истёк → сервер отказывает (проверяет сам, не только компонента);
#   2. лимит одновременных соединений с одного адреса → лишние соединения сразу закрываются.
# Сам публикует сервер с тестовым ключом производителя; свои сертификаты и продукт создаёт в out.
param([int]$Port = 19860)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")
$out = Join-Path $PSScriptRoot "out"
$server = Join-Path $root "tools\CodeGuard.LicenseServer\bin\Release\net10.0\win-x64\publish\CodeGuard.LicenseServer.exe"
$pack = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
$vendor = Join-Path $root "test\keys\vendor-test.key"
# Пароли тестовых PFX — случайные на каждый прогон: литералов паролей в репозитории нет
$serverPassword = [guid]::NewGuid().ToString("N"); $clientPassword = [guid]::NewGuid().ToString("N")
$fail = 0
function Check($n, $c, $d = "") { if ($c) { Write-Host "[ OK ] $n $d" } else { Write-Host "[FAIL] $n $d" -ForegroundColor Red; $script:fail++ } }
. (Join-Path $PSScriptRoot "..\setup\tls-client.ps1")

$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if ((Test-Path $vsInstaller) -and (($env:PATH -split ";") -notcontains $vsInstaller)) { $env:PATH = "$vsInstaller;$env:PATH" }

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $out "products") | Out-Null

# Клиент с истёкшим сроком: делаем самоподписанный сертификат в прошлом через New-SelfSignedCertificate
function New-ExpiredClientPfx([string]$pfxPath, [string]$cerPath, [string]$password) {
    $cert = New-SelfSignedCertificate -Subject "CN=Expired Client" -KeyAlgorithm RSA -KeyLength 2048 `
        -CertStoreLocation Cert:\CurrentUser\My -NotBefore (Get-Date).AddDays(-40) -NotAfter (Get-Date).AddDays(-10) `
        -KeyExportPolicy Exportable -Type Custom -KeyUsage DigitalSignature, KeyEncipherment -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.2")
    $sec = ConvertTo-SecureString $password -AsPlainText -Force
    Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $sec | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
    Remove-Item $cert.PSPath -Force -ErrorAction SilentlyContinue
}

$srv = $null
try {
    Write-Host "Building packer and license server (test vendor key)..."
    dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
    # Сервер — всегда с тестовым ключом производителя: после боевой сборки в bin\Release лежит сервер с боевым ключом
    dotnet publish (Join-Path $root "tools\CodeGuard.LicenseServer") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "license server publish failed" }

    # Сертификат сервера, клиент с действующим сроком, продукт
    $serverOut = & $pack newcert --out (Join-Path $out "server") --usage server --password $serverPassword
    $serverKeyId = ([regex]::Match(($serverOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
    $validOut = & $pack newcert --out (Join-Path $out "valid") --usage client --subject "CN=Valid Client" --password $clientPassword
    $validKeyId = ([regex]::Match(($validOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
    [System.IO.File]::WriteAllBytes((Join-Path $out "Secret.epf"), [System.Text.Encoding]::UTF8.GetBytes("payload"))
    & $pack pack --in (Join-Path $out "Secret.epf") --out (Join-Path $out "products\Secret.cgp") --server-cert (Join-Path $out "server.cer") | Out-Null

    # Истёкший клиент
    New-ExpiredClientPfx (Join-Path $out "expired.pfx") (Join-Path $out "expired.cer") $clientPassword
    $expiredKeyId = ([regex]::Match((& $pack keyid --cert (Join-Path $out "expired.cer") | Out-String), 'KeyId:\s+([0-9A-F]+)')).Groups[1].Value

    # Лицензии для обоих клиентов, подпись
    $lic = @{ serverKeyId = $serverKeyId; version = 1; licenses = @(
        @{ keyId = $validKeyId; licensedTo = "Valid"; maxConnections = 0 },
        @{ keyId = $expiredKeyId; licensedTo = "Expired"; maxConnections = 0 }) }
    ($lic | ConvertTo-Json -Depth 5) | Set-Content (Join-Path $out "licenses.json") -Encoding UTF8
    & $pack sign-licenses --in (Join-Path $out "licenses.json") --key $vendor --yes 1 | Out-Null

    Write-Host "Starting console server (max-per-address 3)..."
    $srv = Start-Process -FilePath $server -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out "srv.out") -RedirectStandardError (Join-Path $out "srv.err") `
        -ArgumentList @("--cert", "`"$(Join-Path $out 'server.pfx')`"", "--cert-password", $serverPassword,
            "--licenses", "`"$(Join-Path $out 'licenses.json')`"", "--products", "`"$(Join-Path $out 'products')`"",
            "--port", "$Port", "--state", "`"$(Join-Path $out 'state')`"", "--max-per-address", "3")
    Start-Sleep -Seconds 3
    if ($srv.HasExited) { Get-Content (Join-Path $out "srv.err") | Write-Host; throw "server exited" }

    # 1. Действующий клиент получает продукт
    $ok = $false
    try { $c = Get-Product $Port (Join-Path $out "server.cer") (Join-Path $out "valid.pfx") $clientPassword "Secret"; $ok = $c -is [byte[]] } catch { }
    Check "valid client served" $ok

    # 2. Истёкший клиентский сертификат — отказ на сервере
    $r = "served"
    try { Get-Product $Port (Join-Path $out "server.cer") (Join-Path $out "expired.pfx") $clientPassword "Secret" | Out-Null } catch { $r = $_.Exception.Message }
    Check "expired client certificate denied by server" ($r -match "истёк")

    # 3. Лимит соединений с одного адреса: открываем 4 сырых TCP при лимите 3, лишнее должно быть закрыто
    $socks = @()
    for ($i = 0; $i -lt 3; $i++) { $t = New-Object System.Net.Sockets.TcpClient; $t.Connect("127.0.0.1", $Port); $socks += $t }
    Start-Sleep -Milliseconds 300
    $extra = New-Object System.Net.Sockets.TcpClient; $extra.Connect("127.0.0.1", $Port)
    Start-Sleep -Milliseconds 800
    # Сервер закрывает лишнее соединение: чтение вернёт 0 (EOF)
    $extra.ReceiveTimeout = 2000
    $closed = $false
    try { $closed = ($extra.Client.Receive((New-Object byte[] 1)) -eq 0) } catch { $closed = $true }
    Check "connection over per-address limit is dropped" $closed
    foreach ($s in $socks) { $s.Close() }; $extra.Close()
    # После закрытия слотов новое соединение снова принимается
    Start-Sleep -Milliseconds 500
    $again = $false
    try { $c = Get-Product $Port (Join-Path $out "server.cer") (Join-Path $out "valid.pfx") $clientPassword "Secret"; $again = $c -is [byte[]] } catch { }
    Check "connection accepted again after slots freed" $again
}
finally {
    if ($srv -and -not $srv.HasExited) { Stop-Process -Id $srv.Id -Force }
    Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq "CN=Expired Client" } | ForEach-Object { Remove-Item $_.PSPath -Force -ErrorAction SilentlyContinue }
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "Server protocol checks OK" -ForegroundColor Green
exit 0
