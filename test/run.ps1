# Сквозная проверка компоненты через C++-хост (эмуляция платформы на оригинальных заголовках 1С):
#   1. упаковщиком создаются сертификаты (клиент с лицензией, посторонний клиент, сервер) и продукт
#      из пробного файла со случайными байтами (шифруется на сертификат сервера);
#   2. публикуются компонента (NativeAOT, без защищаемых данных) и сервер лицензий;
#   3. сервер запускается на localhost, host.exe (MSVC) загружает DLL как 1cv8 и проверяет Извлечь во всех вариантах.
# Использование: .\run.ps1 [-SkipPublish] [-Port 19780]
param(
    [switch]$SkipPublish,
    [int]$Port = 19780
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)

# Компоновщику NativeAOT нужен vswhere.exe в PATH
$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if (($env:PATH -split ";") -notcontains $vsInstaller) { $env:PATH = "$vsInstaller;$env:PATH" }
$out = Join-Path $PSScriptRoot "out"
$dist = Join-Path $out "dist"
$products = Join-Path $out "products"
$packProject = Join-Path $root "tools\CodeGuard.Pack"
$serverExe = Join-Path $root "tools\CodeGuard.LicenseServer\bin\Release\net10.0\win-x64\publish\CodeGuard.LicenseServer.exe"
# Пароли тестовых PFX — случайные на каждый прогон (литералов паролей в репозитории нет); сохраняются в
# out\passwords.json для -SkipPublish и test\prompt.ps1, которые работают с теми же PFX
$passwordsFile = Join-Path $out "passwords.json"
if ($SkipPublish) {
    $saved = Get-Content $passwordsFile -Raw | ConvertFrom-Json
    $userPassword = $saved.user; $strangerPassword = $saved.stranger; $serverPassword = $saved.server
}
else {
    $userPassword = [guid]::NewGuid().ToString("N")
    $strangerPassword = [guid]::NewGuid().ToString("N")
    $serverPassword = [guid]::NewGuid().ToString("N")
}
$secretName = "Protected.epf"
$product = "Protected"

if (-not $SkipPublish) {
    if (Test-Path $out) { Remove-Item $out -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $out, $products | Out-Null
    @{ user = $userPassword; stranger = $strangerPassword; server = $serverPassword } | ConvertTo-Json |
        Set-Content -Path $passwordsFile -Encoding ASCII

    Write-Host "Building packer and license server..."
    dotnet build $packProject -c Release -nologo -v q
    if ($LASTEXITCODE -ne 0) { throw "packer build failed" }
    dotnet publish (Join-Path $root "tools\CodeGuard.LicenseServer") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')"
    if ($LASTEXITCODE -ne 0) { throw "license server publish failed" }
    $pack = Join-Path $packProject "bin\Release\net10.0\CodeGuard.Pack.exe"

    Write-Host "Creating test certificates..."
    $userOut = & $pack newcert --out (Join-Path $out "user") --usage client --subject "CN=CodeGuard Test User" --password $userPassword
    if ($LASTEXITCODE -ne 0) { throw "newcert user failed" }
    & $pack newcert --out (Join-Path $out "stranger") --usage client --subject "CN=Stranger" --password $strangerPassword | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "newcert stranger failed" }
    $serverOut = & $pack newcert --out (Join-Path $out "server") --usage server --password $serverPassword
    if ($LASTEXITCODE -ne 0) { throw "newcert server failed" }
    $userKeyId = ([regex]::Match(($userOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value

    # Пробный "секрет": текст + немного случайных байтов, чтобы проверить двоичную точность
    $secret = Join-Path $out $secretName
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("CodeGuard test payload " + [guid]::NewGuid().ToString() + "`r`n")
    $random = New-Object byte[] 4096
    (New-Object System.Random).NextBytes($random)
    [System.IO.File]::WriteAllBytes($secret, $bytes + $random)

    Write-Host "Packing product..."
    & $pack pack --in $secret --out (Join-Path $products "$product.cgp") --server-cert (Join-Path $out "server.cer")
    if ($LASTEXITCODE -ne 0) { throw "pack failed" }
    & $pack info --in (Join-Path $products "$product.cgp")

    # Лицензия только для user: без ограничения подключений (host вызывает Извлечь много раз)
    $licObj = @{ licenses = @(@{ keyId = $userKeyId; licensedTo = "Host Test"; maxConnections = 0 }) }
    ($licObj | ConvertTo-Json -Depth 5) | Set-Content -Path (Join-Path $out "licenses.json") -Encoding UTF8
    # Сервер принимает только licenses.json, подписанный производителем для KeyId его сертификата
    $serverKeyId = ([regex]::Match(($serverOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
    & $pack sign-licenses --in (Join-Path $out "licenses.json") --key (Join-Path $root "test\keys\vendor-test.key") --server-keyid $serverKeyId --yes 1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sign-licenses failed" }

    Write-Host "Publishing component (NativeAOT)..."
    dotnet publish (Join-Path $root "CodeGuard.csproj") -c Release -nologo -v q "-p:DistDir=$dist"
    if ($LASTEXITCODE -ne 0) { throw "publish failed" }
}

Write-Host "Building host.exe..."
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) { throw "Visual Studio with C++ tools not found" }
Import-Module (Join-Path $vsPath "Common7\Tools\Microsoft.VisualStudio.DevShell.dll")
Enter-VsDevShell -VsInstallPath $vsPath -DevCmdArguments "-arch=x64 -host_arch=x64" -SkipAutomaticLocation | Out-Null

# Извлечь(сервер, pfx, пароль) устанавливает клиентский сертификат в CurrentUser\My — уберём тестовые
# сертификаты и до, и после теста, чтобы не засорять хранилище.
function Remove-TestCerts {
    # Собрать список целиком: удаление во время перечисления хранилища пропускает элементы
    $certs = @(Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -in @("CN=CodeGuard Test User", "CN=Stranger") })
    foreach ($cert in $certs) { Remove-Item $cert.PSPath -Force -ErrorAction SilentlyContinue }
}

$server = $null
Push-Location (Join-Path $PSScriptRoot "host")
try {
    cl /nologo /EHsc /utf-8 /W3 /I (Join-Path $root "include") host.cpp /Fe:host.exe /link crypt32.lib
    if ($LASTEXITCODE -ne 0) { throw "compilation failed" }

    Remove-TestCerts
    Write-Host "Starting license server on port $Port..."
    $server = Start-Process -FilePath $serverExe -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out "server.log") -ArgumentList @(
        "--licenses", "`"$(Join-Path $out 'licenses.json')`"", "--products", "`"$products`"", "--port", "$Port",
        "--cert", "`"$(Join-Path $out 'server.pfx')`"", "--cert-password", $serverPassword, "--state", "`"$(Join-Path $out 'state')`"")
    Start-Sleep -Seconds 2
    if ($server.HasExited) { Get-Content (Join-Path $out "server.log") | Write-Host; throw "license server exited" }

    # Брошенная старая копия (имитация сбоя): при следующем Извлечь она должна удалиться
    $cgTemp = Join-Path $env:TEMP "CodeGuard"
    New-Item -ItemType Directory -Force -Path $cgTemp | Out-Null
    $staleDir = Join-Path $cgTemp "stale-0000000000000000000000000000dead"
    New-Item -ItemType Directory -Force -Path $staleDir | Out-Null
    Set-Content -Path (Join-Path $staleDir "old.epf") -Value "x"
    (Get-Item $staleDir).LastWriteTimeUtc = (Get-Date).ToUniversalTime().AddDays(-2)

    Write-Host "Running host.exe..."
    & .\host.exe (Join-Path $dist "CodeGuard.dll") "127.0.0.1:$Port" (Join-Path $out "server.cer") $product `
        (Join-Path $out "user.pfx") $userPassword (Join-Path $out $secretName) $secretName (Join-Path $out "stranger.pfx") $strangerPassword
    $code = $LASTEXITCODE

    if (Test-Path $staleDir) { Write-Host "  [FAIL] stale extract not cleaned up" -ForegroundColor Red; if ($code -eq 0) { $code = 1 } }
    else { Write-Host "  [ OK ] stale extract cleaned up on next Извлечь" }
    exit $code
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Remove-TestCerts
    Pop-Location
}
