# Тестовый ключ производителя: создаётся локально при первом запуске тестов и в репозиторий не попадает.
# Возвращает путь к vendor-test.pub. Ключом доверяют только тестовые сборки сервера (-p:VendorPublicKeyFile).
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$base = Join-Path $PSScriptRoot "vendor-test"

if (-not ((Test-Path "$base.key") -and (Test-Path "$base.pub"))) {
    $pack = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
    if (-not (Test-Path $pack)) {
        dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "pack build failed" }
    }
    foreach ($f in "$base.key", "$base.pub") { if (Test-Path $f) { [System.IO.File]::Delete($f) } }
    & $pack newvendorkey --out $base | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "test vendor key generation failed" }
    Write-Host "Created local test vendor key: $base.pub"
}

"$base.pub"
