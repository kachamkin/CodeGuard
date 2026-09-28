<#
.SYNOPSIS
    Подготовка продукта для сервера лицензий одной командой: обфускация -> шифрование на сертификат сервера.

.DESCRIPTION
    Берёт исходную внешнюю обработку (.epf/.erf), обфусцирует её модуль (CodeGuard.Obfuscator) и шифрует
    на сертификат сервера лицензий (CodeGuard.Pack). Результат — <Products>\<Product>.cgp: его кладут в каталог
    products сервера, а имя продукта указывают в licenses.json (products) и в компоненте (свойство Продукт).

    Любой другой файл (не обработку) можно упаковать с -NoObfuscate.
    Компонента CodeGuard.dll от продукта не зависит и собирается отдельно (dotnet publish -c Release).

.EXAMPLE
    .\build-protected.ps1 -Source МояОбработка.epf -ServerCert certs\server.cer -Ib C:\Bases\MyDB -RenamePrivates

.EXAMPLE
    # Произвольный файл без обфускации, сразу в каталог продуктов сервера
    .\build-protected.ps1 -Source Отчёт.pdf -ServerCert server.cer -NoObfuscate -Products C:\CodeGuardLicense\products
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Source,        # защищаемый файл (.epf/.erf или любой с -NoObfuscate)
    [Parameter(Mandatory)][string]$ServerCert,    # сертификат сервера лицензий (.cer)
    [string]$Product,                             # имя продукта (по умолчанию — имя Source без расширения)
    [string]$Products,                            # каталог продуктов (по умолчанию dist\products)
    [string]$Name,                                # имя файла, которое получит клиент (по умолчанию — имя Source)
    [string]$Ib,                                  # файловая база 1С для обфускации (рекомендуется)
    [string]$Server,                              # серверная база 1С: "srv/ref"
    [string]$Platform,                            # путь к 1cv8.exe или каталогу bin
    [switch]$NoObfuscate,                         # пропустить обфускацию
    [switch]$RenamePrivates,                      # обфускация: переименовывать приватные методы
    [string[]]$Keep,                              # обфускация: не переименовывать эти имена
    [switch]$Force                                # обфускация: переименовывать приватные и при Выполнить/Вычислить
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
if (-not $Products) { $Products = Join-Path $root "dist\products" }
if (-not $Name) { $Name = Split-Path $Source -Leaf }
if (-not $Product) { $Product = [System.IO.Path]::GetFileNameWithoutExtension($Source) }

if (-not (Test-Path $Source)) { throw "Исходный файл не найден: $Source" }
if (-not (Test-Path $ServerCert)) { throw "Сертификат сервера не найден: $ServerCert" }
if ($Product -notmatch '^[\p{L}\p{Nd}._-]{1,128}$' -or $Product.Trim('.') -eq '') { throw "Недопустимое имя продукта: $Product" }

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("CodeGuard.Build-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work, $Products | Out-Null

function Step($number, $text) { Write-Host "[$number/2] $text" -ForegroundColor Cyan }

try {
    Write-Host "Сборка инструментов..." -ForegroundColor DarkGray
    if (-not $NoObfuscate) {
        dotnet build (Join-Path $root "tools\CodeGuard.Obfuscator") -c Release -nologo -v q
        if ($LASTEXITCODE -ne 0) { throw "не собрался CodeGuard.Obfuscator" }
    }
    dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q
    if ($LASTEXITCODE -ne 0) { throw "не собрался CodeGuard.Pack" }
    $obfuscator = Join-Path $root "tools\CodeGuard.Obfuscator\bin\Release\net10.0\CodeGuard.Obfuscator.exe"
    $packer = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"

    # --- 1. Обфускация -------------------------------------------------------
    $prepared = $Source
    if ($NoObfuscate) {
        Step 1 "Обфускация пропущена (-NoObfuscate)"
    }
    else {
        Step 1 "Обфускация $Name"
        $prepared = Join-Path $work ("obfuscated" + [System.IO.Path]::GetExtension($Source))
        $obfArgs = @("epf", "--in", $Source, "--out", $prepared)
        if ($Ib) { $obfArgs += @("--ib", $Ib) }
        if ($Server) { $obfArgs += @("--server", $Server) }
        if ($Platform) { $obfArgs += @("--platform", $Platform) }
        if ($RenamePrivates) { $obfArgs += "--rename-privates" }
        if ($Force) { $obfArgs += "--force" }
        if ($Keep) { $obfArgs += @("--keep", ($Keep -join ",")) }
        & $obfuscator @obfArgs
        if ($LASTEXITCODE -ne 0) { throw "обфускация не удалась" }
    }

    # --- 2. Шифрование на сертификат сервера ---------------------------------
    Step 2 "Шифрование на сертификат сервера"
    $target = Join-Path $Products "$Product.cgp"
    & $packer pack --in $prepared --out $target --server-cert $ServerCert --name $Name
    if ($LASTEXITCODE -ne 0) { throw "шифрование не удалось" }

    # --- Итог ----------------------------------------------------------------
    Write-Host ""
    Write-Host "Готово. Продукт для сервера лицензий:" -ForegroundColor Green
    Write-Host ("  {0}  ({1:N0} байт)" -f $target, (Get-Item $target).Length)
    Write-Host ("  продукт: {0}   файл у клиента: {1}" -f $Product, $Name)
    Write-Host ("  обфускация: {0}" -f $(if ($NoObfuscate) { 'нет' } elseif ($RenamePrivates) { 'локальные + приватные' } else { 'локальные' }))
    Write-Host "  дальше: скопировать в каталог products сервера; в licenses.json — ""products"": [""$Product""] (или без списка — все продукты)"
    Write-Host "  в 1С: Защита.Продукт = ""$Product""; Данные = Защита.ИзвлечьДанные(СертификатСервера, Ключ, Пароль)"
}
finally {
    try { Remove-Item $work -Recurse -Force } catch { }
}
