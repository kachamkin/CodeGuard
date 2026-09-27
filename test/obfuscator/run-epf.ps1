# Сквозной тест обфускатора через настоящую 1С:
#   1. собирается Secret.epf с экспортной функцией Контрольная(), приватной Помощник(), локалями и комментарием;
#   2. обфускатор разбирает .epf, обфусцирует модуль и собирает Secret.obf.epf (подкоманда epf);
#   3. Secret.obf.epf снова разбирается — проверяем, что комментарий срезан, приватное/локальные имена
#      переименованы, а экспортное имя сохранено;
#   4. в 1С:Предприятии обе обработки загружаются через ВнешниеОбработки.Создать и вызывается Контрольная(5):
#      результат обфусцированной обработки должен совпасть с оригиналом (== 75) — поведение сохранено.
param(
    [string]$Platform = "C:\Program Files\1cv8\8.3.27.2214\bin\1cv8.exe"
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$proj = Join-Path $root "tools\CodeGuard.Obfuscator"
$exe = Join-Path $proj "bin\Release\net10.0\CodeGuard.Obfuscator.exe"
$out = Join-Path $PSScriptRoot "out-epf"
$ib = Join-Path $out "ib"
$src = Join-Path $out "src"
$check = Join-Path $out "check"
$log = Join-Path $out "result.txt"
$secret = Join-Path $out "Secret.epf"
$obf = Join-Path $out "Secret.obf.epf"
$utf8Bom = New-Object System.Text.UTF8Encoding($true)

function Run1C([string[]]$arguments, [int]$timeoutSec = 120) {
    $p = Start-Process -FilePath $Platform -ArgumentList $arguments -PassThru -NoNewWindow
    if (-not $p.WaitForExit($timeoutSec * 1000)) {
        Stop-Process -Id $p.Id -Force
        throw "1cv8 завис ($timeoutSec c): $($arguments[0])"
    }
    return $p.ExitCode
}

# Каркас XML внешней обработки со свежими идентификаторами (одинаковые uuid у разных обработок недопустимы)
function ProcessorXml([string]$name) {
    return @"
<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" version="2.10">
	<ExternalDataProcessor uuid="$([guid]::NewGuid())">
		<InternalInfo>
			<xr:ContainedObject><xr:ClassId>c3831ec8-d8d5-4f93-8a22-f9bfae07327f</xr:ClassId><xr:ObjectId>$([guid]::NewGuid())</xr:ObjectId></xr:ContainedObject>
		</InternalInfo>
		<Properties><Name>$name</Name><Synonym/><Comment/><DefaultForm/><AuxiliaryForm/></Properties>
		<ChildObjects/>
	</ExternalDataProcessor>
</MetaDataObject>
"@
}

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $ib, (Join-Path $src "Secret\Ext") | Out-Null

Write-Host "Building obfuscator..."
dotnet build $proj -c Release -nologo -v q
if ($LASTEXITCODE -ne 0) { throw "build failed" }

Write-Host "Creating infobase..."
Run1C @("CREATEINFOBASE", "File=`"$ib`"", "/DisableStartupDialogs") | Out-Null

# Исходники защищаемой обработки
$module = @"
// SECRET-COMMENT-MARKER: этот комментарий должен исчезнуть после обфускации
Функция Контрольная(Значение) Экспорт
	Множитель = Помощник(Значение);
	Возврат Значение * Множитель;
КонецФункции

Функция Помощник(Аргумент)
	Перем Сумма;
	Сумма = 0;
	Для Счётчик = 1 По Аргумент Цикл
		Сумма = Сумма + Счётчик;
	КонецЦикла;
	Возврат Сумма;
КонецФункции
"@
[System.IO.File]::WriteAllText((Join-Path $src "Secret.xml"), (ProcessorXml "Secret"), $utf8Bom)
[System.IO.File]::WriteAllText((Join-Path $src "Secret\Ext\ObjectModule.bsl"), $module, $utf8Bom)

Write-Host "Building Secret.epf..."
Run1C @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
    "/LoadExternalDataProcessorOrReportFromFiles", "`"$(Join-Path $src 'Secret.xml')`"", "`"$secret`"") | Out-Null
if (-not (Test-Path $secret)) { throw "Secret.epf was not built" }

Write-Host "Obfuscating via 'epf' subcommand..."
& $exe epf --in $secret --out $obf --ib $ib --platform $Platform --rename-privates
if ($LASTEXITCODE -ne 0) { throw "obfuscation failed" }
if (-not (Test-Path $obf)) { throw "Secret.obf.epf was not produced" }

Write-Host "Dumping obfuscated module for inspection..."
# Каталог создаём заранее: тогда Конфигуратор кладёт корневой XML и дерево внутрь него
New-Item -ItemType Directory -Force -Path $check | Out-Null
Run1C @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
    "/DumpExternalDataProcessorOrReportToFiles", "`"$check`"", "`"$obf`"") | Out-Null
$moduleFile = Get-ChildItem $check -Recurse -Filter ObjectModule.bsl | Select-Object -First 1
if (-not $moduleFile) { throw "ObjectModule.bsl not found in dump of obfuscated epf" }
$obfModule = Get-Content $moduleFile.FullName -Raw -Encoding UTF8

$fail = 0
function Check($name, $cond, $details = "") {
    if ($cond) { Write-Host "[ OK ] $name $details" }
    else { Write-Host "[FAIL] $name $details" -ForegroundColor Red; $script:fail++ }
}

Write-Host ""
Write-Host "=== obfuscated module checks ==="
Check "comment stripped" (-not ($obfModule -match "SECRET-COMMENT-MARKER"))
Check "export function name kept" ($obfModule -match "Контрольная")
Check "private function renamed" (-not ($obfModule -match "Помощник"))
Check "implicit local renamed" (-not ($obfModule -match "Множитель"))
Check "loop variable renamed" (-not ($obfModule -match "Счётчик"))
Check "obfuscated smaller than original" ($obfModule.Length -lt $module.Length) "$($obfModule.Length) < $($module.Length)"

# Функциональная эквивалентность в 1С:Предприятии
$test = @"
Procedure RunTests() Export
	Log = New TextWriter("$log", TextEncoding.UTF8);
	Try
		Orig = ExternalDataProcessors.Create("$secret", True);
		Obf = ExternalDataProcessors.Create("$obf", True);
		ЭталонОригинал = Orig.Контрольная(5);
		Результат = Obf.Контрольная(5);
		Log.WriteLine("[ OK ] original Контрольная(5) = " + ЭталонОригинал);
		If Результат = 75 Then
			Log.WriteLine("[ OK ] obfuscated Контрольная(5) = 75");
		Else
			Log.WriteLine("[FAIL] obfuscated Контрольная(5) = " + Результат);
		EndIf;
		If Результат = ЭталонОригинал Then
			Log.WriteLine("[ OK ] behaviour preserved (obfuscated == original)");
		Else
			Log.WriteLine("[FAIL] behaviour changed: " + Результат + " <> " + ЭталонОригинал);
		EndIf;
	Except
		Log.WriteLine("[FAIL] EXCEPTION: " + ErrorDescription());
	EndTry;
	Log.WriteLine("DONE");
	Log.Close();
EndProcedure
RunTests();
Exit(False);
"@
New-Item -ItemType Directory -Force -Path (Join-Path $src "Test\Ext") | Out-Null
[System.IO.File]::WriteAllText((Join-Path $src "Test.xml"), (ProcessorXml "Test"), $utf8Bom)
[System.IO.File]::WriteAllText((Join-Path $src "Test\Ext\ObjectModule.bsl"), $test, $utf8Bom)

Write-Host "Building Test.epf..."
Run1C @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
    "/LoadExternalDataProcessorOrReportFromFiles", "`"$(Join-Path $src 'Test.xml')`"", "`"$(Join-Path $out 'Test.epf')`"") | Out-Null

Write-Host "Running behavioural test in 1C:Enterprise..."
Run1C @("ENTERPRISE", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
    "/DisableUnsafeActionProtection", "/RunModeOrdinaryApplication",
    "/Execute", "`"$(Join-Path $out 'Test.epf')`"") 120 | Out-Null

Write-Host ""
Write-Host "=== behavioural equivalence (1C:Enterprise) ==="
if (Test-Path $log) {
    Get-Content $log -Encoding UTF8 | ForEach-Object { Write-Host $_; if ($_ -match "\[FAIL\]") { $fail++ } }
} else {
    Write-Host "[FAIL] result.txt was not written" -ForegroundColor Red; $fail++
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "All checks passed" -ForegroundColor Green
exit 0
