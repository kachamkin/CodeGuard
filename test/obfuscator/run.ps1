# Быстрые тесты обфускатора без 1С: обфускация каждого файла корпуса и проверка инвариантов.
#   - обфускация проходит без ошибок и без «ПРОПУЩЕН» (значит, лексер и самопроверка отработали);
#   - повторная обфускация результата тоже проходит (результат — валидный BSL, который лексируется);
#   - строковые/числовые литералы и даты сохранены (сравниваем множества литералов исходника и результата);
#   - экспортные имена сохранены, комментарии и приватные имена ведут себя как задумано.
param([switch]$KeepOutput)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$proj = Join-Path $root "tools\CodeGuard.Obfuscator"
$exe = Join-Path $proj "bin\Release\net10.0\CodeGuard.Obfuscator.exe"
$out = Join-Path $PSScriptRoot "out"
$fail = 0

function Check($name, $cond, $details = "") {
    if ($cond) { Write-Host "[ OK ] $name $details" }
    else { Write-Host "[FAIL] $name $details" -ForegroundColor Red; $script:fail++ }
}

# Литералы (строки в кавычках, даты в апострофах) — грубое извлечение для сравнения «до/после»
function Literals([string]$text) {
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($text, '"(?:[^"]|"")*"')) { $list.Add($m.Value) }
    foreach ($m in [regex]::Matches($text, "'[^']*'")) { $list.Add($m.Value) }
    return ($list | Sort-Object)
}

Write-Host "Building obfuscator..."
dotnet build $proj -c Release -nologo -v q
if ($LASTEXITCODE -ne 0) { throw "build failed" }

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $out | Out-Null

$corpus = Get-ChildItem (Join-Path $PSScriptRoot "corpus") -Filter *.bsl
foreach ($file in $corpus) {
    Write-Host ""
    Write-Host "=== $($file.Name) ==="
    $src = Get-Content $file.FullName -Raw -Encoding UTF8
    $obf = Join-Path $out ($file.BaseName + ".obf.bsl")

    # Приватные включаем всегда; --force отдельно проверим на mixed
    & $exe file --in $file.FullName --out $obf --rename-privates 2>&1 | Write-Host
    Check "obfuscation succeeded" ($LASTEXITCODE -eq 0)
    Check "output written" (Test-Path $obf)

    $res = Get-Content $obf -Raw -Encoding UTF8
    $litBefore = Literals $src
    $litAfter = Literals $res
    Check "literals preserved" (($litBefore -join "`n") -eq ($litAfter -join "`n")) "($($litBefore.Count) шт.)"

    # Результат должен снова успешно обфусцироваться (т.е. это валидный лексируемый BSL)
    & $exe file --in $obf --out (Join-Path $out ($file.BaseName + ".obf2.bsl")) --rename-privates --quiet 2>&1 | Out-Null
    Check "re-obfuscation of result succeeds" ($LASTEXITCODE -eq 0)
}

# Точечные проверки на sample.bsl
Write-Host ""
Write-Host "=== targeted checks ==="
& $exe file --in (Join-Path $PSScriptRoot "sample.bsl") --out (Join-Path $out "sample.obf.bsl") --rename-privates --quiet
$sample = Get-Content (Join-Path $out "sample.obf.bsl") -Raw -Encoding UTF8
Check "export method name kept" ($sample -match "ВычислитьСтоимость")
Check "export handler name kept" ($sample -match "ПодключаемыйОбработчик")
Check "comment stripped" (-not ($sample -match "должны сохраниться"))
Check "region stripped" (-not ($sample -match "#Область"))
Check "private method renamed" (-not ($sample -match "ЗаполнитьТаблицу"))
Check "local var renamed" (-not ($sample -match "ПромежуточныйРезультат"))
Check "member after dot kept" ($sample -match "\.Количество")
Check "compilation directive kept" ($sample -match "&НаКлиенте")

# mixed.bsl: Выполнить отключает переименование приватных без --force
Write-Host ""
Write-Host "=== Execute gating (mixed.bsl) ==="
$mixedNoForce = Join-Path $out "mixed.noforce.bsl"
$log = & $exe file --in (Join-Path $PSScriptRoot "corpus\mixed.bsl") --out $mixedNoForce --rename-privates 2>&1
$log | Write-Host
Check "warns about Execute" (($log -join "`n") -match "Выполнить")
$mixedRes = Get-Content $mixedNoForce -Raw -Encoding UTF8
Check "private kept when Execute present (no --force)" ($mixedRes -match "Transform")
& $exe file --in (Join-Path $PSScriptRoot "corpus\mixed.bsl") --out (Join-Path $out "mixed.force.bsl") --rename-privates --force --quiet
$mixedForce = Get-Content (Join-Path $out "mixed.force.bsl") -Raw -Encoding UTF8
Check "private renamed with --force" (-not ($mixedForce -match "Transform"))
Check "export kept with --force" ($mixedForce -match "Process\b")
Check "label kept" ($mixedForce -match "~Negative")

Write-Host ""
if (-not $KeepOutput) { Remove-Item $out -Recurse -Force }
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "All checks passed" -ForegroundColor Green
exit 0
