# Сквозной тест конвейера build-protected.ps1: обфускация -> шифрование на сертификат сервера -> выдача сервером в 1С.
#   1. создаются сертификаты (клиент, сервер) и обработка Secret.epf (экспортная Контрольная(), приватная Помощник());
#   2. build-protected.ps1 кладёт обфусцированный и зашифрованный продукт в products\Secret.cgp;
#   3. поднимается сервер лицензий; в 1С компонента получает продукт: ИзвлечьДанные(server.cer, pfx, пароль);
#   4. проверяется, что полученная обработка обфусцирована (нет исходных имён/комментария) и её
#      Контрольная(5) = 75 — поведение сохранено через всю цепочку.
param(
    [string]$Platform = "C:\Program Files\1cv8\8.3.27.2214\bin\1cv8.exe",
    [int]$Port = 19782
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$out = Join-Path $PSScriptRoot "out"
$ib = Join-Path $out "ib"
$src = Join-Path $out "src"
$dist = Join-Path $out "dist"
$log = Join-Path $out "result.txt"
$secret = Join-Path $out "Secret.epf"
$products = Join-Path $out "products"
# Пароли тестовых PFX — случайные на каждый прогон: литералов паролей в репозитории нет
$password = [guid]::NewGuid().ToString("N")
$serverPassword = [guid]::NewGuid().ToString("N")
$utf8Bom = New-Object System.Text.UTF8Encoding($true)

$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if ((Test-Path $vsInstaller) -and (($env:PATH -split ";") -notcontains $vsInstaller)) { $env:PATH = "$vsInstaller;$env:PATH" }

function Run1C([string[]]$arguments, [int]$timeoutSec = 120) {
    $p = Start-Process -FilePath $Platform -ArgumentList $arguments -PassThru -NoNewWindow
    if (-not $p.WaitForExit($timeoutSec * 1000)) { Stop-Process -Id $p.Id -Force; throw "1cv8 завис ($timeoutSec c)" }
    return $p.ExitCode
}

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

Write-Host "Creating infobase..."
Run1C @("CREATEINFOBASE", "File=`"$ib`"", "/DisableStartupDialogs") | Out-Null

# Защищаемая обработка
$module = @"
// SECRET-COMMENT-MARKER: комментарий должен исчезнуть после обфускации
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

Write-Host "Creating client and server certificates..."
dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
$packer = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
$userOut = & $packer newcert --out (Join-Path $out "user") --usage client --subject "CN=CodeGuard Pipeline User" --password $password
if ($LASTEXITCODE -ne 0) { throw "newcert (client) failed" }
$keyId = ([regex]::Match(($userOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
$serverOut = & $packer newcert --out (Join-Path $out "server") --usage server --password $serverPassword
if ($LASTEXITCODE -ne 0) { throw "newcert (server) failed" }
$serverCer = Join-Path $out "server.cer"

Write-Host ""
Write-Host "=== running build-protected.ps1 (obfuscate -> pack for server) ==="
& (Join-Path $root "build-protected.ps1") -Source $secret -ServerCert $serverCer -Products $products `
    -Ib $ib -Platform $Platform -RenamePrivates
if ($LASTEXITCODE -ne 0) { throw "build-protected.ps1 failed" }
if (-not (Test-Path (Join-Path $products "Secret.cgp"))) { throw "products\Secret.cgp was not produced" }

Write-Host "Publishing component and license server..."
dotnet publish (Join-Path $root "CodeGuard.csproj") -c Release -nologo -v q "-p:DistDir=$dist" "-p:SkipSigning=true"
if ($LASTEXITCODE -ne 0) { throw "component publish failed" }
dotnet publish (Join-Path $root "tools\CodeGuard.LicenseServer") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "license server publish failed" }
$dll = Join-Path $dist "CodeGuard.dll"
$serverExe = Join-Path $root "tools\CodeGuard.LicenseServer\bin\Release\net10.0\win-x64\publish\CodeGuard.LicenseServer.exe"

$licObj = @{ licenses = @(@{ keyId = $keyId; licensedTo = "Pipeline"; maxConnections = 0; products = @("Secret") }) }
($licObj | ConvertTo-Json -Depth 5) | Set-Content -Path (Join-Path $out "licenses.json") -Encoding UTF8
# Сервер принимает только licenses.json, подписанный производителем для KeyId его сертификата
$serverKeyId = ([regex]::Match(($serverOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
& $packer sign-licenses --in (Join-Path $out "licenses.json") --key (Join-Path $root "test\keys\vendor-test.key") --server-keyid $serverKeyId --yes 1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sign-licenses failed" }
$server = Start-Process -FilePath $serverExe -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out "server.log") -ArgumentList @(
    "--licenses", "`"$(Join-Path $out 'licenses.json')`"", "--products", "`"$products`"", "--port", "$Port",
    "--cert", "`"$(Join-Path $out 'server.pfx')`"", "--cert-password", $serverPassword, "--state", "`"$(Join-Path $out 'state')`"")
Start-Sleep -Seconds 2
if ($server.HasExited) { Get-Content (Join-Path $out "server.log") | Write-Host; throw "license server exited" }

$fail = 0
function Check($name, $cond, $details = "") {
    if ($cond) { Write-Host "[ OK ] $name $details" }
    else { Write-Host "[FAIL] $name $details" -ForegroundColor Red; $script:fail++ }
}

# Тестовая обработка: подключает компоненту, получает продукт как ДвоичныеДанные, проверяет поведение и пишет копию наружу
# (обфускацию потом надёжно проверим выгрузкой Конфигуратором в PowerShell — без гаданий о кодировке)
$pfx = Join-Path $out "user.pfx"
$extracted = Join-Path $out "extracted.epf"
$test = @"
Procedure RunTests() Export
	Log = New TextWriter("$log", TextEncoding.UTF8);
	Try
		Attached = AttachAddIn("$dll", "CG", AddInType.Native);
		Log.WriteLine(?(Attached, "[ OK ] AttachAddIn(CodeGuard.dll)", "[FAIL] AttachAddIn"));
		Guard = New("AddIn.CG.CodeGuard");
		Guard.СерверЛицензий = "127.0.0.1:$Port";
		Guard.Продукт = "Secret";

		Data = Guard.ИзвлечьДанные("$serverCer", "$pfx", "$password");
		Log.WriteLine("FileName from server: " + Guard.ИмяФайла);
		If Data = Undefined Then
			Log.WriteLine("[FAIL] ИзвлечьДанные: " + Guard.ПоследняяОшибка);
		Else
			Log.WriteLine("[ OK ] ИзвлечьДанные -> " + Data.Размер() + " bytes");

			// Толстый клиент создаёт обработку только из файла (Подключить здесь адрес временного хранилища не
			// принимает): пишем копию — она же нужна для внешней проверки обфускации
			Data.Записать("$extracted");
			Obr = ExternalDataProcessors.Create("$extracted", True);
			Result = Obr.Контрольная(5);
			Log.WriteLine(?(Result = 75, "[ OK ] behaviour preserved: Контрольная(5) = 75", "[FAIL] Контрольная(5) = " + Result));
			Obr = Undefined;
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

Write-Host ""
Write-Host "Building and running verification processor in 1C..."
Run1C @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
    "/LoadExternalDataProcessorOrReportFromFiles", "`"$(Join-Path $src 'Test.xml')`"", "`"$(Join-Path $out 'Test.epf')`"") | Out-Null
Run1C @("ENTERPRISE", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
    "/DisableUnsafeActionProtection", "/RunModeOrdinaryApplication", "/Execute", "`"$(Join-Path $out 'Test.epf')`"") 120 | Out-Null
if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force }

# ИзвлечьДанные(сервер, pfx, пароль) устанавливает клиентский сертификат в CurrentUser\My — уберём тестовый
# (список собираем целиком: удаление во время перечисления пропускает элементы)
$leftover = @(Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -eq "CN=CodeGuard Pipeline User" })
foreach ($cert in $leftover) { Remove-Item $cert.PSPath -Force -ErrorAction SilentlyContinue }

Write-Host ""
Write-Host "=== end-to-end result (1C:Enterprise) ==="
if (Test-Path $log) {
    Get-Content $log -Encoding UTF8 | ForEach-Object { Write-Host $_; if ($_ -match "\[FAIL\]") { $fail++ } }
} else {
    Write-Host "[FAIL] result.txt not written" -ForegroundColor Red; $fail++
}

# Надёжная проверка обфускации: выгружаем извлечённую обработку Конфигуратором и грепаем модуль
Write-Host ""
Write-Host "=== obfuscation of extracted processor ==="
$extracted = Join-Path $out "extracted.epf"
if (Test-Path $extracted) {
    $check = Join-Path $out "check"
    New-Item -ItemType Directory -Force -Path $check | Out-Null
    Run1C @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/DumpExternalDataProcessorOrReportToFiles", "`"$check`"", "`"$extracted`"") | Out-Null
    $moduleFile = Get-ChildItem $check -Recurse -Filter ObjectModule.bsl | Select-Object -First 1
    $m = if ($moduleFile) { Get-Content $moduleFile.FullName -Raw -Encoding UTF8 } else { "" }
    Check "extracted module dumped" ([bool]$moduleFile)
    Check "comment stripped" (-not ($m -match "SECRET-COMMENT-MARKER"))
    Check "private name obfuscated" (-not ($m -match "Помощник"))
    Check "export name preserved" ($m -match "Контрольная")
} else {
    Check "extracted.epf produced" $false
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "Pipeline end-to-end OK" -ForegroundColor Green
exit 0
