# Проверка образца samples\1c в ТОНКОМ клиенте (режим синхронных вызовов «Не использовать»):
#   1. из XML собирается конфигурация: модули образца как есть, константы, общий макет с CodeGuard.zip,
#      плюс тестовые модули CGТестКлиент/CGТестСервер (сценарий запускается из ПриНачалеРаботыСистемы);
#   2. синтаксический контроль модулей (/CheckModules) для тонкого клиента и сервера;
#   3. консольный сервер лицензий (лимит подключений 1) и сценарий в 1cv8c.exe: активация по PFX →
#      продукт по отпечатку → работа обработки на сервере в безопасном режиме → продление → кэш →
#      второй сеанс упирается в лимит → освобождение → второй сеанс получает подключение.
# Клиентский сертификат, который ставит активация, удаляется после теста.
param(
    [string]$Platform = "C:\Program Files\1cv8\8.3.27.2214\bin\1cv8.exe",
    [int]$Port = 19880
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$thinClient = Join-Path (Split-Path $Platform) "1cv8c.exe"
$samples = Join-Path $root "samples\1c"
$out = Join-Path $PSScriptRoot "out"
$ib = Join-Path $out "ib"
$cfg = Join-Path $out "cfg"
$epfSrc = Join-Path $out "epf"
$dist = Join-Path $out "dist"
$products = Join-Path $out "products"
$log = Join-Path $out "result.txt"
$pack = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
$serverExe = Join-Path $root "tools\CodeGuard.LicenseServer\bin\Release\net10.0\win-x64\publish\CodeGuard.LicenseServer.exe"
$subject = "CN=CodeGuard Sample Test"
# Пароли тестовых PFX — случайные на каждый прогон: литералов паролей в репозитории нет
$clientPassword = [guid]::NewGuid().ToString("N")
$serverPassword = [guid]::NewGuid().ToString("N")
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$fail = 0
function Check($n, $c, $d = "") { if ($c) { Write-Host "[ OK ] $n $d" } else { Write-Host "[FAIL] $n $d" -ForegroundColor Red; $script:fail++ } }

$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if ((Test-Path $vsInstaller) -and (($env:PATH -split ";") -notcontains $vsInstaller)) { $env:PATH = "$vsInstaller;$env:PATH" }

function Run1C([string]$exe, [string[]]$arguments, [int]$timeoutSec = 180) {
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -NoNewWindow
    $null = $p.Handle
    if (-not $p.WaitForExit($timeoutSec * 1000)) { Stop-Process -Id $p.Id -Force; throw "$(Split-Path $exe -Leaf) завис ($timeoutSec c)" }
    return $p.ExitCode
}

function Write-Bom([string]$path, [string]$text) {
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    [System.IO.File]::WriteAllText($path, $text, $utf8Bom)
}

function Remove-TestCert {
    $certs = @(Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq $subject })
    foreach ($cert in $certs) { Remove-Item $cert.PSPath -Force -ErrorAction SilentlyContinue }
}

# Описание объекта конфигурации в формате выгрузки (заголовок MetaDataObject берётся из выгрузки пустой базы)
function Write-Object([string]$path, [string]$body) {
    Write-Bom $path ($script:header + "`r`n" + $body + "`r`n</MetaDataObject>`r`n")
}

function Add-CommonModule([string]$name, [bool]$client, [bool]$server, [bool]$serverCall, [string]$text) {
    $flags = "<Global>false</Global><ClientManagedApplication>$($client.ToString().ToLower())</ClientManagedApplication>" +
        "<Server>$($server.ToString().ToLower())</Server><ExternalConnection>false</ExternalConnection>" +
        "<ClientOrdinaryApplication>$($client.ToString().ToLower())</ClientOrdinaryApplication>" +
        "<ServerCall>$($serverCall.ToString().ToLower())</ServerCall><Privileged>false</Privileged><ReturnValuesReuse>DontUse</ReturnValuesReuse>"
    Write-Object (Join-Path $cfg "CommonModules\$name.xml") "<CommonModule uuid=`"$([guid]::NewGuid())`"><Properties><Name>$name</Name><Synonym/><Comment/>$flags</Properties></CommonModule>"
    Write-Bom (Join-Path $cfg "CommonModules\$name\Ext\Module.bsl") $text
    $script:children += "<CommonModule>$name</CommonModule>"
}

function Add-Constant([string]$name, [string]$typeXml) {
    $types = foreach ($t in @(@("ConstantManager", "Manager"), @("ConstantValueManager", "ValueManager"), @("ConstantValueKey", "ValueKey"))) {
        "<xr:GeneratedType name=`"$($t[0]).$name`" category=`"$($t[1])`"><xr:TypeId>$([guid]::NewGuid())</xr:TypeId><xr:ValueId>$([guid]::NewGuid())</xr:ValueId></xr:GeneratedType>"
    }
    Write-Object (Join-Path $cfg "Constants\$name.xml") ("<Constant uuid=`"$([guid]::NewGuid())`"><InternalInfo>" + ($types -join "") +
        "</InternalInfo><Properties><Name>$name</Name><Synonym/><Comment/><Type>$typeXml</Type></Properties></Constant>")
    $script:constants += "<Constant>$name</Constant>"
}

function Get-Sample([string]$file) { return [System.IO.File]::ReadAllText((Join-Path $samples $file), [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF) }

# Тестовый сценарий (клиент): параметры приходят через /C "cgtest;адрес;server.cer;лог;pfx;пароль"
$testClient = @'
Асинх Процедура ВыполнитьАсинх(Знач Строка) Экспорт

	Части = СтрРазделить(Строка, ";");
	Лог = Части[3];
	Попытка
		CGТестСервер.Настроить(Части[1], Части[2]);

		Успешно = Ждать CodeGuardКлиент.АктивироватьАсинх(Части[4], Части[5], "Secret");
		Отметить(Лог, Успешно, "activation installs the key");
		Отметить(Лог, ЗначениеЗаполнено(CGТестСервер.Отпечаток()), "thumbprint saved to constant");
		Отметить(Лог, Не CodeGuardКлиент.ЛицензияДействует(), "activation does not hold a lease");

		Имя = Ждать CodeGuardКлиент.ПолучитьПродуктАсинх("Secret", Новый УникальныйИдентификатор);
		Отметить(Лог, Имя <> Неопределено, "product obtained by thumbprint (no password)");
		Отметить(Лог, CodeGuardКлиент.ЛицензияДействует(), "lease active after product obtained");
		Отметить(Лог, Имя <> Неопределено И CGТестСервер.Контрольная(Имя, 2) = 30, "product works on server in safe mode");

		CodeGuardКлиент.ПродлитьЛицензию();
		Отметить(Лог, CodeGuardКлиент.ЛицензияДействует(), "renew keeps lease");

		Имя2 = Ждать CodeGuardКлиент.ПолучитьПродуктАсинх("Secret", Новый УникальныйИдентификатор);
		Отметить(Лог, Имя2 = Имя, "second call returns cached product");

		// Другой «сеанс» с тем же ключом: лимит 1 занят
		Настройки = CodeGuardВызовСервера.НастройкиЛицензирования();
		Второй = Новый("AddIn.CG.CodeGuard");
		Второй.СерверЛицензий = Настройки.СерверЛицензий;
		Второй.Продукт = "Secret";
		Второй.ОтпечатокСертификата = Настройки.Отпечаток;
		Отметить(Лог, Второй.Извлечь(Настройки.СертификатСервера) = "" И СтрНайти(Второй.ПоследняяОшибка, "лимит") > 0,
			"another session denied while the slot is held: " + Второй.ПоследняяОшибка);

		CodeGuardКлиент.ОсвободитьЛицензию();
		Отметить(Лог, Не CodeGuardКлиент.ЛицензияДействует(), "release frees the lease");
		Путь = Второй.Извлечь(Настройки.СертификатСервера);
		Отметить(Лог, Путь <> "", "after release another session gets the slot " + Второй.ПоследняяОшибка);
		Второй.ОсвободитьЛицензию();
	Исключение
		CGТестСервер.Записать(Лог, "[FAIL] EXCEPTION: " + ПодробноеПредставлениеОшибки(ИнформацияОбОшибке()));
	КонецПопытки;
	CGТестСервер.Записать(Лог, "DONE");
	ЗавершитьРаботуСистемы(Ложь);

КонецПроцедуры

Процедура Отметить(Лог, Условие, Текст)
	CGТестСервер.Записать(Лог, ?(Условие, "[ OK ] ", "[FAIL] ") + Текст);
КонецПроцедуры
'@

$testServer = @'
Процедура Настроить(Знач Адрес, Знач ФайлСертификата) Экспорт
	Константы.АдресСервераЛицензий.Установить(Адрес);
	Константы.СертификатСервераЛицензий.Установить(Новый ХранилищеЗначения(Новый ДвоичныеДанные(ФайлСертификата)));
	Константы.ОтпечатокКлючаЛицензии.Установить("");
КонецПроцедуры

Функция Отпечаток() Экспорт
	Возврат Константы.ОтпечатокКлючаЛицензии.Получить();
КонецФункции

Функция Контрольная(Знач Имя, Знач Значение) Экспорт
	Возврат ВнешниеОбработки.Создать(Имя).Контрольная(Значение);
КонецФункции

Процедура Записать(Знач Лог, Знач Текст) Экспорт
	Запись = Новый ЗаписьТекста(Лог, КодировкаТекста.UTF8, , Истина);
	Запись.ЗаписатьСтроку(Текст);
	Запись.Закрыть();
КонецПроцедуры
'@

$appHook = @'

// --- только для теста: запуск сценария
Процедура ПриНачалеРаботыСистемы()
	Если СтрНачинаетсяС(ПараметрЗапуска, "cgtest;") Тогда
		CGТестКлиент.ВыполнитьАсинх(ПараметрЗапуска);
	КонецЕсли;
КонецПроцедуры
'@

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $ib, $products | Out-Null

$server = $null
try {
    Remove-TestCert

    Write-Host "Building packer, license server (test vendor key) and component..."
    dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
    dotnet publish (Join-Path $root "tools\CodeGuard.LicenseServer") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "license server publish failed" }
    dotnet publish (Join-Path $root "CodeGuard.csproj") -c Release -nologo -v q "-p:DistDir=$dist" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "component publish failed" }

    Write-Host "Creating infobase and product..."
    Run1C $Platform @("CREATEINFOBASE", "File=`"$ib`"", "/DisableStartupDialogs") | Out-Null
    Write-Bom (Join-Path $epfSrc "Secret.xml") @"
<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" version="2.10">
	<ExternalDataProcessor uuid="$([guid]::NewGuid())">
		<InternalInfo>
			<xr:ContainedObject><xr:ClassId>c3831ec8-d8d5-4f93-8a22-f9bfae07327f</xr:ClassId><xr:ObjectId>$([guid]::NewGuid())</xr:ObjectId></xr:ContainedObject>
		</InternalInfo>
		<Properties><Name>Secret</Name><Synonym/><Comment/><DefaultForm/><AuxiliaryForm/></Properties>
		<ChildObjects/>
	</ExternalDataProcessor>
</MetaDataObject>
"@
    Write-Bom (Join-Path $epfSrc "Secret\Ext\ObjectModule.bsl") "Функция Контрольная(Значение) Экспорт`r`n`tВозврат Значение * 15;`r`nКонецФункции"
    Run1C $Platform @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/LoadExternalDataProcessorOrReportFromFiles", "`"$(Join-Path $epfSrc 'Secret.xml')`"", "`"$(Join-Path $out 'Secret.epf')`"") | Out-Null

    Write-Host "Building configuration from the sample modules..."
    Run1C $Platform @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages", "/DumpConfigToFiles", "`"$cfg`"") | Out-Null
    $configXml = [System.IO.File]::ReadAllText((Join-Path $cfg "Configuration.xml"), [System.Text.Encoding]::UTF8)
    $script:header = ([regex]::Match($configXml, '<\?xml[^>]*\?>\s*<MetaDataObject[^>]*>')).Value
    $script:children = @()
    $script:constants = @()

    Write-Object (Join-Path $cfg "CommonTemplates\CodeGuard.xml") "<CommonTemplate uuid=`"$([guid]::NewGuid())`"><Properties><Name>CodeGuard</Name><Synonym/><Comment/><TemplateType>AddIn</TemplateType></Properties></CommonTemplate>"
    New-Item -ItemType Directory -Force -Path (Join-Path $cfg "CommonTemplates\CodeGuard\Ext") | Out-Null
    Copy-Item (Join-Path $dist "CodeGuard.zip") (Join-Path $cfg "CommonTemplates\CodeGuard\Ext\Template.bin")
    $templates = @("<CommonTemplate>CodeGuard</CommonTemplate>")

    Add-CommonModule "CodeGuardКлиент" $true $false $false (Get-Sample "CodeGuardКлиент.bsl")
    Add-CommonModule "CodeGuardВызовСервера" $false $true $true (Get-Sample "CodeGuardВызовСервера.bsl")
    Add-CommonModule "CGТестКлиент" $true $false $false $testClient
    Add-CommonModule "CGТестСервер" $false $true $true $testServer
    Add-Constant "АдресСервераЛицензий" "<v8:Type>xs:string</v8:Type><v8:StringQualifiers><v8:Length>100</v8:Length><v8:AllowedLength>Variable</v8:AllowedLength></v8:StringQualifiers>"
    Add-Constant "СертификатСервераЛицензий" "<v8:Type>v8:ValueStorage</v8:Type>"
    Add-Constant "ОтпечатокКлючаЛицензии" "<v8:Type>xs:string</v8:Type><v8:StringQualifiers><v8:Length>40</v8:Length><v8:AllowedLength>Variable</v8:AllowedLength></v8:StringQualifiers>"
    Write-Bom (Join-Path $cfg "Ext\ManagedApplicationModule.bsl") ((Get-Sample "МодульУправляемогоПриложения.bsl") + $appHook)

    $configXml = $configXml.Replace("<Language>Русский</Language>",
        "<Language>Русский</Language>" + (($templates + $script:children + $script:constants) -join ""))
    [System.IO.File]::WriteAllText((Join-Path $cfg "Configuration.xml"), $configXml, $utf8Bom)
    Remove-Item (Join-Path $cfg "ConfigDumpInfo.xml") -ErrorAction SilentlyContinue

    $loadLog = Join-Path $out "load.log"
    $code = Run1C $Platform @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/LoadConfigFromFiles", "`"$cfg`"", "/UpdateDBCfg", "/Out", "`"$loadLog`"") 600
    Check "configuration with the sample modules loaded" ($code -eq 0) ((Get-Content $loadLog -ErrorAction SilentlyContinue) -join " ")
    if ($code -ne 0) { throw "configuration load failed" }

    $checkLog = Join-Path $out "check.log"
    $code = Run1C $Platform @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/CheckModules", "-ThinClient", "-Server", "/Out", "`"$checkLog`"") 300
    $checkText = (Get-Content $checkLog -Encoding UTF8 -ErrorAction SilentlyContinue) -join "`n"
    Check "syntax check (thin client + server)" ($code -eq 0) $checkText

    Write-Host "Certificates, licenses and license server..."
    $serverOut = & $pack newcert --out (Join-Path $out "server") --usage server --password $serverPassword
    $serverKeyId = ([regex]::Match(($serverOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
    $clientOut = & $pack newcert --out (Join-Path $out "client") --usage client --subject $subject --password $clientPassword
    $clientKeyId = ([regex]::Match(($clientOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
    & $pack pack --in (Join-Path $out "Secret.epf") --out (Join-Path $products "Secret.cgp") --server-cert (Join-Path $out "server.cer") | Out-Null
    $lic = @{ licenses = @(@{ keyId = $clientKeyId; licensedTo = "Sample Test"; maxConnections = 1 }) }
    ($lic | ConvertTo-Json -Depth 5) | Set-Content (Join-Path $out "licenses.json") -Encoding UTF8
    & $pack sign-licenses --in (Join-Path $out "licenses.json") --key (Join-Path $root "test\keys\vendor-test.key") --server-keyid $serverKeyId --yes 1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sign-licenses failed" }

    $server = Start-Process -FilePath $serverExe -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out "server.log") -ArgumentList @(
        "--cert", "`"$(Join-Path $out 'server.pfx')`"", "--cert-password", $serverPassword,
        "--licenses", "`"$(Join-Path $out 'licenses.json')`"", "--products", "`"$products`"",
        "--port", "$Port", "--state", "`"$(Join-Path $out 'state')`"")
    Start-Sleep -Seconds 2
    if ($server.HasExited) { Get-Content (Join-Path $out "server.log") | Write-Host; throw "license server exited" }

    Write-Host "Running the scenario in the thin client..."
    $parameters = "cgtest;127.0.0.1:$Port;$(Join-Path $out 'server.cer');$log;$(Join-Path $out 'client.pfx');$clientPassword"
    $code = Run1C $thinClient @("/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages", "/C", "`"$parameters`"") 180
    $lines = @(Get-Content $log -Encoding UTF8 -ErrorAction SilentlyContinue)
    foreach ($line in $lines) {
        if ($line -match '\[ OK \]') { Write-Host $line.Trim([char]0xFEFF) }
        elseif ($line -match '\[FAIL\]') { Write-Host $line.Trim([char]0xFEFF) -ForegroundColor Red; $fail++ }
    }
    Check "thin client scenario finished" (($lines -match 'DONE').Count -gt 0) "exit=$code"
    Check "all scenario steps ran" (($lines -match '\[ OK \]').Count -eq 11) "ok=$(($lines -match '\[ OK \]').Count)"
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Remove-TestCert
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "1C sample (thin client) OK" -ForegroundColor Green
exit 0
