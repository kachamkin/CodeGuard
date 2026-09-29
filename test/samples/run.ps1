# Проверка образца samples\1c в ТОНКОМ клиенте (режим синхронных вызовов «Не использовать»), два варианта:
#   client — компонента на клиенте, аренда у объекта в модуле приложения (samples\1c\*.bsl); базу создаёт
#            samples\1c\deploy.ps1, сценарий начинается с формы активации первого запуска;
#   server — компонента на сервере 1С, аренда переживает серверный вызов: идентификатор в параметре сеанса,
#            продление и освобождение новым объектом через ПодхватитьАренду (samples\1c\server\*.bsl);
#   hybrid — продукт на сервере 1С, аренду подхватывает, продлевает и при выходе возвращает клиент
#            (samples\1c\hybrid\*.bsl + серверная часть из samples\1c\server); базу создаёт
#            samples\1c\deploy.ps1 -Variant hybrid, сценарий начинается с формы активации первого запуска.
# Для каждого варианта из XML собирается конфигурация с модулями образца как есть (константы, общий макет
# с CodeGuard.zip, параметры сеанса), выполняется синтаксический контроль, и в 1cv8c.exe проходит сценарий
# против консольного сервера лицензий с лимитом 1 подключение. Сертификат, который ставит активация,
# удаляется после каждого варианта.
param(
    [string]$Platform = "C:\Program Files\1cv8\8.3.27.2214\bin\1cv8.exe",
    [int]$Port = 19880,
    [int]$LeaseTtl = 30   # короткий TTL сервера лицензий, чтобы проверить освобождение слота после конца сеанса
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$thinClient = Join-Path (Split-Path $Platform) "1cv8c.exe"
$samples = Join-Path $root "samples\1c"
$out = Join-Path $PSScriptRoot "out"
$dist = Join-Path $out "dist"
$products = Join-Path $out "products"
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

. (Join-Path $PSScriptRoot "..\setup\tls-client.ps1")

function Get-Sample([string]$file) { return [System.IO.File]::ReadAllText((Join-Path $samples $file), [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF) }

# Описание объекта конфигурации в формате выгрузки (заголовок MetaDataObject — из выгрузки пустой базы)
function Write-Object([string]$path, [string]$body) {
    Write-Bom $path ($script:header + "`r`n" + $body + "`r`n</MetaDataObject>`r`n")
}

$stringType = "<v8:Type>xs:string</v8:Type><v8:StringQualifiers><v8:Length>{0}</v8:Length><v8:AllowedLength>Variable</v8:AllowedLength></v8:StringQualifiers>"

# Собирает конфигурацию варианта и загружает её в новую базу. Возвращает путь к базе.
# -Deploy: базу создаёт samples\1c\deploy.ps1 (все объекты образца, как для рабочей базы), тест добавляет к ней
# свои модули и перехват запуска; $appModule — только добавка к модулю приложения образца.
function New-VariantBase([string]$name, [object[]]$modules, [string]$appModule, [string[]]$sessionParameters, [string]$sessionModule,
    [switch]$Deploy, [string]$DeployVariant = "client") {
    $dir = Join-Path $out $name
    $ib = Join-Path $dir "ib"
    $cfg = Join-Path $dir "cfg"
    New-Item -ItemType Directory -Force -Path $ib | Out-Null
    $session = @(); $commonModules = @(); $constants = @()

    if ($Deploy) {
        Run1C $Platform @("CREATEINFOBASE", "File=`"$ib`"", "/DisableStartupDialogs") | Out-Null
        $deployError = ""
        try { & (Join-Path $samples "deploy.ps1") -Connection "File=`"$ib`";" -Variant $DeployVariant -Platform $Platform -Component (Join-Path $dist "CodeGuard.zip") | Out-Null }
        catch { $deployError = $_.Exception.Message }
        Check "[$name] samples\1c\deploy.ps1 -Variant $DeployVariant created the configuration (template, constants, modules, form, commands)" (-not $deployError) $deployError
        if ($deployError) { throw "deploy.ps1 failed" }
        Run1C $Platform @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages", "/DumpConfigToFiles", "`"$cfg`"") | Out-Null
        # Запуск образца оставляем вызываемым из сценария, а сам запуск перехватывает тест
        $sampleApp = [System.IO.File]::ReadAllText((Join-Path $cfg "Ext\ManagedApplicationModule.bsl"), [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
        $appModule = $sampleApp.Replace("Процедура ПриНачалеРаботыСистемы()", "Процедура ПриНачалеРаботыСистемыОбразца()") + $appModule
    }
    else {
        Copy-Item $script:baseDump $cfg -Recurse
    }

    foreach ($p in $sessionParameters) {
        Write-Object (Join-Path $cfg "SessionParameters\$p.xml") ("<SessionParameter uuid=`"$([guid]::NewGuid())`"><Properties><Name>$p</Name><Synonym/><Comment/>" +
            "<Type>$($stringType -f 0)</Type></Properties></SessionParameter>")
        $session += "<SessionParameter>$p</SessionParameter>"
    }

    if (-not $Deploy) {
        Write-Object (Join-Path $cfg "CommonTemplates\CodeGuard.xml") "<CommonTemplate uuid=`"$([guid]::NewGuid())`"><Properties><Name>CodeGuard</Name><Synonym/><Comment/><TemplateType>AddIn</TemplateType></Properties></CommonTemplate>"
        New-Item -ItemType Directory -Force -Path (Join-Path $cfg "CommonTemplates\CodeGuard\Ext") | Out-Null
        Copy-Item (Join-Path $dist "CodeGuard.zip") (Join-Path $cfg "CommonTemplates\CodeGuard\Ext\Template.bin")
        $commonModules += "<CommonTemplate>CodeGuard</CommonTemplate>"
    }

    foreach ($m in $modules) {
        $flags = "<Global>false</Global><ClientManagedApplication>$($m.Client)</ClientManagedApplication><Server>$($m.Server)</Server>" +
            "<ExternalConnection>false</ExternalConnection><ClientOrdinaryApplication>$($m.Client)</ClientOrdinaryApplication>" +
            "<ServerCall>$($m.Call)</ServerCall><Privileged>false</Privileged><ReturnValuesReuse>DontUse</ReturnValuesReuse>"
        Write-Object (Join-Path $cfg "CommonModules\$($m.Name).xml") "<CommonModule uuid=`"$([guid]::NewGuid())`"><Properties><Name>$($m.Name)</Name><Synonym/><Comment/>$flags</Properties></CommonModule>"
        Write-Bom (Join-Path $cfg "CommonModules\$($m.Name)\Ext\Module.bsl") $m.Text
        $commonModules += "<CommonModule>$($m.Name)</CommonModule>"
    }

    $sampleConstants = if ($Deploy) { @() } else { @(@("АдресСервераЛицензий", ($stringType -f 100)),
        @("СертификатСервераЛицензий", "<v8:Type>v8:ValueStorage</v8:Type>"), @("ОтпечатокКлючаЛицензии", ($stringType -f 40))) }
    foreach ($c in $sampleConstants) {
        $types = foreach ($t in @(@("ConstantManager", "Manager"), @("ConstantValueManager", "ValueManager"), @("ConstantValueKey", "ValueKey"))) {
            "<xr:GeneratedType name=`"$($t[0]).$($c[0])`" category=`"$($t[1])`"><xr:TypeId>$([guid]::NewGuid())</xr:TypeId><xr:ValueId>$([guid]::NewGuid())</xr:ValueId></xr:GeneratedType>"
        }
        Write-Object (Join-Path $cfg "Constants\$($c[0]).xml") ("<Constant uuid=`"$([guid]::NewGuid())`"><InternalInfo>" + ($types -join "") +
            "</InternalInfo><Properties><Name>$($c[0])</Name><Synonym/><Comment/><Type>$($c[1])</Type></Properties></Constant>")
        $constants += "<Constant>$($c[0])</Constant>"
    }

    Write-Bom (Join-Path $cfg "Ext\ManagedApplicationModule.bsl") $appModule
    if ($sessionModule) { Write-Bom (Join-Path $cfg "Ext\SessionModule.bsl") $sessionModule }

    $configPath = Join-Path $cfg "Configuration.xml"
    $configXml = [System.IO.File]::ReadAllText($configPath, [System.Text.Encoding]::UTF8)
    $configXml = $configXml.Replace("<Language>Русский</Language>", "<Language>Русский</Language>" +
        (($session + $commonModules + $constants) -join ""))
    [System.IO.File]::WriteAllText($configPath, $configXml, $utf8Bom)
    Remove-Item (Join-Path $cfg "ConfigDumpInfo.xml") -ErrorAction SilentlyContinue

    if (-not $Deploy) { Run1C $Platform @("CREATEINFOBASE", "File=`"$ib`"", "/DisableStartupDialogs") | Out-Null }
    $loadLog = Join-Path $dir "load.log"
    $code = Run1C $Platform @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/LoadConfigFromFiles", "`"$cfg`"", "/UpdateDBCfg", "/Out", "`"$loadLog`"") 600
    Check "[$name] configuration with the sample modules loaded" ($code -eq 0) ($(if ($code -ne 0) { (Get-Content $loadLog -ErrorAction SilentlyContinue) -join " " }))
    if ($code -ne 0) { throw "configuration load failed" }

    $checkLog = Join-Path $dir "check.log"
    $code = Run1C $Platform @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/CheckModules", "-ThinClient", "-Server", "/Out", "`"$checkLog`"") 300
    Check "[$name] syntax check (thin client + server)" ($code -eq 0) ((Get-Content $checkLog -Encoding UTF8 -ErrorAction SilentlyContinue) -join " ")
    return $ib
}

# Запускает сценарий в тонком клиенте; тестовый модуль пишет строки [ OK ]/[FAIL] и DONE в лог
function Invoke-Scenario([string]$name, [string]$ib, [int]$expectedOk, [bool]$releasedAtExit) {
    $log = Join-Path $out "$name\result.txt"
    $parameters = "cgtest;127.0.0.1:$Port;$(Join-Path $out 'server.cer');$log;$(Join-Path $out 'client.pfx');$clientPassword"
    $code = Run1C $thinClient @("/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages", "/C", "`"$parameters`"") 180
    $lines = @(Get-Content $log -Encoding UTF8 -ErrorAction SilentlyContinue)
    foreach ($line in $lines) {
        $text = $line.Trim([char]0xFEFF)
        if ($text -match '\[ OK \]') { Write-Host "[$name] $text" }
        elseif ($text -match '\[FAIL\]') { Write-Host "[$name] $text" -ForegroundColor Red; $script:fail++ }
    }
    Check "[$name] thin client scenario finished" (($lines -match 'DONE').Count -gt 0) "exit=$code"
    Check "[$name] all scenario steps ran" (($lines -match '\[ OK \]').Count -eq $expectedOk) "ok=$(($lines -match '\[ OK \]').Count) of $expectedOk"

    # Сеанс вышел, держа аренду (лимит 1). Вариант client возвращает её в ПриЗавершенииРаботыСистемы (без
    # серверного вызова); вариант server при выходе вызвать сервер не может — слот освобождается по TTL.
    $free, $reason = Test-SlotFree
    if ($releasedAtExit) {
        Check "[$name] lease returned when the session ended" $free $reason
        return
    }
    Check "[$name] right after exit the slot is still held (no server calls at exit)" ((-not $free) -and $reason -match "лимит") $reason
    $started = Get-Date
    while (-not $free -and ((Get-Date) - $started).TotalSeconds -lt ($LeaseTtl + 15)) {
        Start-Sleep -Seconds 3
        $free, $reason = Test-SlotFree
    }
    Check "[$name] slot returned by TTL after the session ended" $free "after $([int]((Get-Date) - $started).TotalSeconds) s (TTL $LeaseTtl s) $reason"
}

# Свободен ли слот лицензии (лимит 1): берёт продукт по TLS и сразу возвращает аренду. Возвращает (Булево, причина).
function Test-SlotFree {
    try {
        $bytes = Get-Product $Port (Join-Path $out "server.cer") (Join-Path $out "client.pfx") $clientPassword "Secret"
        return ($bytes -is [byte[]]), ""
    }
    catch { return $false, $_.Exception.Message }
}

# --- Тестовые модули 1С

$testServer = @'
Процедура Настроить(Знач Адрес, Знач ФайлСертификата) Экспорт
	Константы.АдресСервераЛицензий.Установить(Адрес);
	Константы.СертификатСервераЛицензий.Установить(Новый ХранилищеЗначения(Новый ДвоичныеДанные(ФайлСертификата)));
	Константы.ОтпечатокКлючаЛицензии.Установить("");
КонецПроцедуры

Функция Отпечаток() Экспорт
	Возврат Константы.ОтпечатокКлючаЛицензии.Получить();
КонецФункции

Процедура УстановитьОтпечаток(Знач Отпечаток) Экспорт
	Константы.ОтпечатокКлючаЛицензии.Установить(Отпечаток);
КонецПроцедуры

// Сохранены ли в константах адрес, сертификат сервера (как в файле) и отпечаток ключа
Функция НастройкиСохранены(Знач Адрес, Знач ФайлСертификата) Экспорт
	Сертификат = Константы.СертификатСервераЛицензий.Получить().Получить();
	Возврат Константы.АдресСервераЛицензий.Получить() = Адрес И ЗначениеЗаполнено(Константы.ОтпечатокКлючаЛицензии.Получить())
		И Сертификат <> Неопределено И Base64Строка(Сертификат) = Base64Строка(Новый ДвоичныеДанные(ФайлСертификата));
КонецФункции

// Обработка, подключённая по имени (все варианты: продукт подключается без файла)
Функция Контрольная(Знач Имя, Знач Значение) Экспорт
	Возврат ВнешниеОбработки.Создать(Имя).Контрольная(Значение);
КонецФункции

// Другой «сеанс» с тем же ключом: "" — получил подключение (объект вернёт его в конце вызова), иначе причина отказа
Функция ДругойСеансИзвлекает() Экспорт
	Настройки = CodeGuardВызовСервера.НастройкиЛицензирования();
	ПодключитьВнешнююКомпоненту("ОбщийМакет.CodeGuard", "CG", ТипВнешнейКомпоненты.Native);
	Другой = Новый("AddIn.CG.CodeGuard");
	Другой.СерверЛицензий = Настройки.СерверЛицензий;
	Другой.Продукт = "Secret";
	Другой.ОтпечатокСертификата = Настройки.Отпечаток;
	Если Другой.ИзвлечьДанные(Настройки.СертификатСервера) = Неопределено Тогда
		Возврат Другой.ПоследняяОшибка;
	КонецЕсли;
	Возврат "";
КонецФункции

// Число файлов и каталогов в %TEMP%\CodeGuard: компонента 2.0 туда ничего не пишет
Функция ФайловCodeGuard() Экспорт
	Возврат НайтиФайлы(КаталогВременныхФайлов() + "CodeGuard", "*").Количество();
КонецФункции

// Безопасный режим — так продукт подключается в клиентском варианте: можно ли там создать объект компоненты
// (без него проверка лицензии внутри продукта невозможна). "" — можно, иначе текст ошибки
Функция КомпонентаВБезопасномРежиме() Экспорт
	УстановитьБезопасныйРежим(Истина);
	Попытка
		ПодключитьВнешнююКомпоненту("ОбщийМакет.CodeGuard", "CG", ТипВнешнейКомпоненты.Native);
		Защита = Новый("AddIn.CG.CodeGuard");
		Возврат "";
	Исключение
		Возврат КраткоеПредставлениеОшибки(ИнформацияОбОшибке());
	КонецПопытки;
КонецФункции

Процедура Записать(Знач Лог, Знач Текст) Экспорт
	Запись = Новый ЗаписьТекста(Лог, КодировкаТекста.UTF8, , Истина);
	Запись.ЗаписатьСтроку(Текст);
	Запись.Закрыть();
КонецПроцедуры
'@

# Для вариантов с параметрами сеанса (server, hybrid). Сюда же как есть добавляется образец модуля объекта
# защищённой обработки (samples\1c\server\МодульОбъектаЗащищеннойОбработки.bsl): его код выполняется так же, как в
# продукте, — на сервере 1С в небезопасном режиме (общий тестовый продукт Secret.epf нужен и клиентскому варианту)
$testServerSession = @'

// Защищённый метод образца: результат или текст отказа проверки лицензии
Функция ЗащищенныйРасчет(Знач Значение) Экспорт
	Попытка
		Возврат Рассчитать(Значение);
	Исключение
		Возврат КраткоеПредставлениеОшибки(ИнформацияОбОшибке());
	КонецПопытки;
КонецФункции

// Остаётся ли включённым привилегированный режим после проверки (защищённый метод должен работать с правами
// пользователя)
Функция ПривилегированныйПослеПроверки() Экспорт
	ЛицензияCodeGuardДействует();
	Возврат ПривилегированныйРежим();
КонецФункции

Функция АрендаСеанса() Экспорт
	УстановитьПривилегированныйРежим(Истина);
	Возврат ПараметрыСеанса.АрендаCodeGuard;
КонецФункции

// Освобождает аренду сеанса на сервере лицензий, не трогая параметры сеанса и клиента: для них она «потеряна»
Процедура ОсвободитьАрендуВОбходКлиента() Экспорт
	УстановитьПривилегированныйРежим(Истина);
	Настройки = CodeGuardВызовСервера.НастройкиЛицензирования();
	ПодключитьВнешнююКомпоненту("ОбщийМакет.CodeGuard", "CG", ТипВнешнейКомпоненты.Native);
	Объект = Новый("AddIn.CG.CodeGuard");
	Объект.СерверЛицензий = Настройки.СерверЛицензий;
	Объект.ОтпечатокСертификата = Настройки.Отпечаток;
	Если Объект.ПодхватитьАренду(ПараметрыСеанса.АрендаCodeGuard, Настройки.СертификатСервера) Тогда
		Объект.ОсвободитьЛицензию();
	КонецЕсли;
КонецПроцедуры
'@

$mark = @'

Процедура Отметить(Лог, Условие, Текст)
	CGТестСервер.Записать(Лог, ?(Условие, "[ OK ] ", "[FAIL] ") + Текст);
КонецПроцедуры
'@

$findForm = @'

// Открытая форма активации лицензии (её открывает запуск образца), Неопределено — не открыта
Функция ОткрытаяФормаАктивации()
	Для Каждого Окно Из ПолучитьОкна() Цикл
		Для Каждого Форма Из Окно.Содержимое Цикл
			Если Форма.ИмяФормы = "ОбщаяФорма.АктивацияЛицензииCodeGuard" И Форма.Открыта() Тогда
				Возврат Форма;
			КонецЕсли;
		КонецЦикла;
	КонецЦикла;
	Возврат Неопределено;
КонецФункции
'@

$hybridScenario = @'
Асинх Процедура ВыполнитьАсинх(Знач Строка) Экспорт

	Части = СтрРазделить(Строка, ";");
	Лог = Части[3];
	Попытка
		// Первый запуск базы: лицензирование не настроено — запуск открывает форму активации
		Ждать CodeGuardГибридКлиент.ПриНачалеРаботыАсинх();
		Форма = ОткрытаяФормаАктивации();
		Отметить(Лог, Форма <> Неопределено И Форма.РежимАктивации = "Полная",
			"first run: startup opens the activation form for the 1C server and the workstation");
		Если Форма <> Неопределено Тогда
			// Ввод как у администратора: адрес, server.cer, PFX и пароль — и «Активировать»
			Форма.СерверЛицензий = Части[1];
			Форма.ФайлСертификатаСервера = Части[2];
			Форма.ФайлКлюча = Части[4];
			Форма.Пароль = Части[5];
			Активировано = Ждать Форма.АктивироватьАсинх();
			Отметить(Лог, Активировано, "activation from the form: key installed on the 1C server and on the workstation");
			Отметить(Лог, Не Форма.Открыта(), "the form closes after activation");
		КонецЕсли;
		Отметить(Лог, CGТестСервер.НастройкиСохранены(Части[1], Части[2]), "address, server certificate and thumbprint saved");
		Отметить(Лог, CodeGuardГибридКлиент.ЛицензияДействует() И ЗащитаCodeGuard.ИдентификаторАренды = CGТестСервер.АрендаСеанса(),
			"the form took the session license: the 1C server got the product, the client holds the lease");
		Отметить(Лог, CGТестСервер.Контрольная(CodeGuardСервер.ПолучитьПродукт("Secret"), 2) = 30,
			"processor connected on the 1C server works");
		Отметить(Лог, СтрНайти(CGТестСервер.ДругойСеансИзвлекает(), "лимит") > 0, "one lease for the session (limit 1 taken)");
		// Проверка лицензии внутри продукта на сервере 1С, когда аренду держит клиент
		Отметить(Лог, CGТестСервер.ЗащищенныйРасчет(2) = 30, "processor self-check works with the client-held lease");
		Отметить(Лог, СтрНайти(CGТестСервер.ДругойСеансИзвлекает(), "лимит") > 0 И CodeGuardГибридКлиент.ЛицензияДействует(),
			"processor self-check kept the client-held lease");
		CodeGuardГибридКлиент.ПродлитьЛицензию();
		Отметить(Лог, CodeGuardГибридКлиент.ЛицензияДействует(), "renewed on the client");

		// Сервер лицензий «забыл» аренду (как после истечения TTL): при продлении клиент берёт новую через сервер 1С
		Прежняя = ЗащитаCodeGuard.ИдентификаторАренды;
		CGТестСервер.ОсвободитьАрендуВОбходКлиента();
		CodeGuardГибридКлиент.ПродлитьЛицензию();
		Отметить(Лог, CodeGuardГибридКлиент.ЛицензияДействует() И ЗащитаCodeGuard.ИдентификаторАренды <> Прежняя
			И ЗащитаCodeGuard.ИдентификаторАренды = CGТестСервер.АрендаСеанса(), "lost lease re-acquired through the 1C server");
		Отметить(Лог, CGТестСервер.Контрольная(CodeGuardСервер.ПолучитьПродукт("Secret"), 2) = 30, "product available again");
		Отметить(Лог, СтрНайти(CGТестСервер.ДругойСеансИзвлекает(), "лимит") > 0, "still one lease after re-acquire");

		// Ключа нет на сервере 1С (сервер 1С перенесли, сменили учётную запись службы): запуск открывает форму в
		// режиме «Сервер». В файловой базе сервер 1С и клиент — один пользователь Windows и одно хранилище, поэтому
		// «нет ключа» моделируется отпечатком, которого нет нигде: первым его не находит сервер 1С
		CodeGuardГибридКлиент.ОсвободитьЛицензию();
		CodeGuardСервер.ОсвободитьАренду();
		Отпечаток = CGТестСервер.Отпечаток();
		CGТестСервер.УстановитьОтпечаток("00000000000000000000000000000000000000AA");
		Ждать CodeGuardГибридКлиент.ПриНачалеРаботыАсинх();
		Форма = ОткрытаяФормаАктивации();
		Отметить(Лог, Форма <> Неопределено И Форма.РежимАктивации = "Сервер",
			"no key on the 1C server: startup opens the activation form for the 1C server");
		Если Форма <> Неопределено Тогда
			Форма.Закрыть();
		КонецЕсли;
		CGТестСервер.УстановитьОтпечаток(Отпечаток);

		// Выходим с удерживаемой арендой: её вернёт ПриЗавершении (проверяет run.ps1 после выхода)
		Имя = Ждать CodeGuardГибридКлиент.ПриНачалеРаботыАсинх();
		Отметить(Лог, Имя <> Неопределено И CodeGuardГибридКлиент.ЛицензияДействует(), "license taken again at startup before exit");
	Исключение
		CGТестСервер.Записать(Лог, "[FAIL] EXCEPTION: " + ПодробноеПредставлениеОшибки(ИнформацияОбОшибке()));
	КонецПопытки;
	CGТестСервер.Записать(Лог, "DONE");
	ЗавершитьРаботуСистемы(Истина); // ПриЗавершении возвращает аренду вызовом компоненты на клиенте

КонецПроцедуры
'@ + $mark + $findForm

# Параметры приходят через /C "cgtest;адрес;server.cer;лог;pfx;пароль"
$clientScenario = @'
Асинх Процедура ВыполнитьАсинх(Знач Строка) Экспорт

	Части = СтрРазделить(Строка, ";");
	Лог = Части[3];
	Попытка
		// Продукт здесь подключается в безопасном режиме: компонента внутри него запрещена, поэтому проверки
		// лицензии внутри продукта в клиентском варианте нет (компонента на сервере ещё не подключалась)
		Ошибка = CGТестСервер.КомпонентаВБезопасномРежиме();
		Отметить(Лог, Ошибка <> "", "safe mode forbids the add-in inside the product: " + Ошибка);

		// Первый запуск базы: лицензирование не настроено — запуск открывает форму активации
		Ждать CodeGuardКлиент.ПриНачалеРаботыАсинх();
		Форма = ОткрытаяФормаАктивации();
		Отметить(Лог, Форма <> Неопределено, "first run: startup opens the activation form");
		Если Форма <> Неопределено Тогда
			// Ввод как у администратора: адрес, server.cer, PFX и пароль — и «Активировать»
			Форма.СерверЛицензий = Части[1];
			Форма.ФайлСертификатаСервера = Части[2];
			Форма.ФайлКлюча = Части[4];
			Форма.Пароль = Части[5];
			Активировано = Ждать Форма.АктивироватьАсинх();
			Отметить(Лог, Активировано, "activation from the form");
			Отметить(Лог, Не Форма.Открыта(), "the form closes after activation");
		КонецЕсли;
		Отметить(Лог, CodeGuardКлиент.ЛицензияДействует() И ПродуктCodeGuard <> Неопределено, "the form took the session license right away");
		Отметить(Лог, CGТестСервер.НастройкиСохранены(Части[1], Части[2]), "address, server certificate and thumbprint saved");
		Описание = CodeGuardВызовСервера.ОписаниеСертификата();
		Отметить(Лог, СтрНайти(Описание, "отпечаток") > 0, "stored server certificate described: " + Описание);

		// Первый запуск на рабочем месте без ключа (в хранилище нет сертификата с этим отпечатком) — снова форма
		CodeGuardКлиент.ОсвободитьЛицензию();
		CGТестСервер.УстановитьОтпечаток("00000000000000000000000000000000000000AA");
		Ждать CodeGuardКлиент.ПриНачалеРаботыАсинх();
		Форма = ОткрытаяФормаАктивации();
		Отметить(Лог, Форма <> Неопределено, "workstation without the key: startup opens the activation form");
		Если Форма <> Неопределено Тогда
			Форма.Закрыть();
		КонецЕсли;

		CGТестСервер.Настроить(Части[1], Части[2]);

		Успешно = Ждать CodeGuardКлиент.АктивироватьАсинх(Части[4], Части[5], "Secret");
		Отметить(Лог, Успешно, "activation installs the key");
		Отметить(Лог, ЗначениеЗаполнено(CGТестСервер.Отпечаток()), "thumbprint saved to constant");
		Отметить(Лог, Не CodeGuardКлиент.ЛицензияДействует(), "activation does not hold a lease");

		Имя = Ждать CodeGuardКлиент.ПолучитьПродуктАсинх("Secret", Новый УникальныйИдентификатор);
		Отметить(Лог, Имя <> Неопределено, "product obtained by thumbprint (no password)");
		Отметить(Лог, CodeGuardКлиент.ЛицензияДействует(), "lease active after product obtained");
		Отметить(Лог, Имя <> Неопределено И CGТестСервер.Контрольная(Имя, 2) = 30, "product works on server in safe mode");

		// Ошибка подключения (данные — не обработка): исключение, а данные во временном хранилище не остаются
		АдресМусора = ПоместитьВоВременноеХранилище(ПолучитьДвоичныеДанныеИзСтроки("не обработка"), Новый УникальныйИдентификатор);
		Ошибка = Ложь;
		Попытка
			CodeGuardВызовСервера.ПодключитьПродукт(АдресМусора);
		Исключение
			Ошибка = Истина;
		КонецПопытки;
		Отметить(Лог, Ошибка, "invalid product data: attach raises an error");
		Отметить(Лог, ПолучитьИзВременногоХранилища(АдресМусора) = Неопределено, "invalid product data: removed from temp storage");

		CodeGuardКлиент.ПродлитьЛицензию();
		Отметить(Лог, CodeGuardКлиент.ЛицензияДействует(), "renew keeps lease");

		Имя2 = Ждать CodeGuardКлиент.ПолучитьПродуктАсинх("Secret", Новый УникальныйИдентификатор);
		Отметить(Лог, Имя2 = Имя, "second call returns cached product");

		// Другой «сеанс» с тем же ключом: лимит 1 занят
		Ошибка = CGТестСервер.ДругойСеансИзвлекает();
		Отметить(Лог, СтрНайти(Ошибка, "лимит") > 0, "another session denied while the slot is held: " + Ошибка);

		CodeGuardКлиент.ОсвободитьЛицензию();
		Отметить(Лог, Не CodeGuardКлиент.ЛицензияДействует(), "release frees the lease");
		Отметить(Лог, CGТестСервер.ДругойСеансИзвлекает() = "", "after release another session gets the slot");

		// Выходим с удерживаемой арендой: её должен вернуть обработчик завершения (проверяет run.ps1 после выхода)
		Ждать CodeGuardКлиент.ПолучитьПродуктАсинх("Secret", Новый УникальныйИдентификатор);
		Отметить(Лог, CodeGuardКлиент.ЛицензияДействует(), "lease taken again before exit");
	Исключение
		CGТестСервер.Записать(Лог, "[FAIL] EXCEPTION: " + ПодробноеПредставлениеОшибки(ИнформацияОбОшибке()));
	КонецПопытки;
	CGТестСервер.Записать(Лог, "DONE");
	ЗавершитьРаботуСистемы(Истина); // как обычный выход: вызываются ПередЗавершением и ПриЗавершении

КонецПроцедуры
'@ + $mark + $findForm

$serverScenario = @'
Асинх Процедура ВыполнитьАсинх(Знач Строка) Экспорт

	Части = СтрРазделить(Строка, ";");
	Лог = Части[3];
	Попытка
		CGТестСервер.Настроить(Части[1], Части[2]);
		ФайловДо = CGТестСервер.ФайловCodeGuard();
		CodeGuardСервер.АктивироватьСервер(Новый ДвоичныеДанные(Части[4]), Части[5], "Secret");
		Отметить(Лог, ЗначениеЗаполнено(CGТестСервер.Отпечаток()), "server activation saves the thumbprint");

		// Серверный вызов: объект компоненты уничтожается в его конце, подключение должно остаться за сеансом
		Имя = CodeGuardСервер.ПолучитьПродукт("Secret");
		Отметить(Лог, ЗначениеЗаполнено(Имя), "product connected on the 1C server from binary data: " + Имя);
		Отметить(Лог, CGТестСервер.Контрольная(Имя, 2) = 30, "processor works by name in another server call");
		Ошибка = CGТестСервер.ДругойСеансИзвлекает();
		Отметить(Лог, СтрНайти(Ошибка, "лимит") > 0, "lease survived the server call: another session denied: " + Ошибка);

		Отметить(Лог, CodeGuardСервер.ПродлитьАренду(), "renewed in another server call by a new object");
		Отметить(Лог, CodeGuardСервер.ПолучитьПродукт("Secret") = Имя, "second call returns the same processor");
		Отметить(Лог, СтрНайти(CGТестСервер.ДругойСеансИзвлекает(), "лимит") > 0, "still one lease for the session");

		// Проверка лицензии внутри продукта (образец модуля объекта): свой объект компоненты, аренда сеанса
		Отметить(Лог, CGТестСервер.ЗащищенныйРасчет(2) = 30, "processor self-check: licensed method runs");
		Отметить(Лог, СтрНайти(CGТестСервер.ДругойСеансИзвлекает(), "лимит") > 0,
			"processor self-check kept the session lease and took no extra slot");
		Отметить(Лог, Не CGТестСервер.ПривилегированныйПослеПроверки(), "processor self-check leaves no privileged mode behind");
		// Аренда пропала на сервере лицензий (как после истечения TTL), а параметр сеанса ещё хранит её
		// идентификатор: проверка должна получить отказ сервера, а не довериться параметру сеанса
		CGТестСервер.ОсвободитьАрендуВОбходКлиента();
		Результат = CGТестСервер.ЗащищенныйРасчет(2);
		Отметить(Лог, ТипЗнч(Результат) = Тип("Строка") И СтрНайти(Результат, "Нет действующей лицензии") > 0,
			"processor self-check refuses when the license server no longer knows the lease");

		CodeGuardСервер.ОсвободитьАренду();
		Отметить(Лог, Не CodeGuardСервер.ПродлитьАренду(), "no lease after release");
		Результат = CGТестСервер.ЗащищенныйРасчет(2);
		Отметить(Лог, ТипЗнч(Результат) = Тип("Строка") И СтрНайти(Результат, "Нет действующей лицензии") > 0,
			"processor self-check refuses after the session released the lease");
		Отметить(Лог, CGТестСервер.ДругойСеансИзвлекает() = "", "after release another session gets the slot");
		Отметить(Лог, CGТестСервер.ДругойСеансИзвлекает() = "", "default ReleaseOnDestroy returns the slot at the end of a call");
		Отметить(Лог, CGТестСервер.ФайловCodeGuard() = ФайловДо, "nothing written to %TEMP%\CodeGuard");

		// Выходим с удерживаемой арендой: её должен вернуть обработчик завершения (проверяет run.ps1 после выхода)
		CodeGuardСервер.ПолучитьПродукт("Secret");
		Отметить(Лог, СтрНайти(CGТестСервер.ДругойСеансИзвлекает(), "лимит") > 0, "lease taken again before exit");
	Исключение
		CGТестСервер.Записать(Лог, "[FAIL] EXCEPTION: " + ПодробноеПредставлениеОшибки(ИнформацияОбОшибке()));
	КонецПопытки;
	CGТестСервер.Записать(Лог, "DONE");
	ЗавершитьРаботуСистемы(Истина); // как обычный выход: вызываются ПередЗавершением и ПриЗавершении

КонецПроцедуры
'@ + $mark

function Get-AppHook([string]$callFirst) {
    return @"

// --- только для теста: запуск сценария
Процедура ПриНачалеРаботыСистемы()
	$callFirst
	Если СтрНачинаетсяС(ПараметрЗапуска, "cgtest;") Тогда
		CGТестКлиент.ВыполнитьАсинх(ПараметрЗапуска);
	КонецЕсли;
КонецПроцедуры
"@
}

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $products | Out-Null

$server = $null
try {
    Remove-TestCert

    Write-Host "Building packer, license server (test vendor key) and component..."
    dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
    dotnet publish (Join-Path $root "tools\CodeGuard.LicenseServer") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "license server publish failed" }
    dotnet publish (Join-Path $root "CodeGuard.csproj") -c Release -nologo -v q "-p:DistDir=$dist" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "component publish failed" }

    Write-Host "Building the product and the base configuration dump..."
    $buildIb = Join-Path $out "build-ib"
    $epfSrc = Join-Path $out "epf"
    Run1C $Platform @("CREATEINFOBASE", "File=`"$buildIb`"", "/DisableStartupDialogs") | Out-Null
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
    Run1C $Platform @("DESIGNER", "/F", "`"$buildIb`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/LoadExternalDataProcessorOrReportFromFiles", "`"$(Join-Path $epfSrc 'Secret.xml')`"", "`"$(Join-Path $out 'Secret.epf')`"") | Out-Null
    $script:baseDump = Join-Path $out "base"
    Run1C $Platform @("DESIGNER", "/F", "`"$buildIb`"", "/DisableStartupDialogs", "/DisableStartupMessages", "/DumpConfigToFiles", "`"$script:baseDump`"") | Out-Null
    $baseXml = [System.IO.File]::ReadAllText((Join-Path $script:baseDump "Configuration.xml"), [System.Text.Encoding]::UTF8)
    $script:header = ([regex]::Match($baseXml, '<\?xml[^>]*\?>\s*<MetaDataObject[^>]*>')).Value

    Write-Host "Certificates, licenses and license server (limit 1)..."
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
        "--port", "$Port", "--ttl", "$LeaseTtl", "--state", "`"$(Join-Path $out 'state')`"")
    Start-Sleep -Seconds 2
    if ($server.HasExited) { Get-Content (Join-Path $out "server.log") | Write-Host; throw "license server exited" }

    $serverCall = Get-Sample "CodeGuardВызовСервера.bsl"
    $testClientModule = { param($text) @{ Name = "CGТестКлиент"; Client = "true"; Server = "false"; Call = "false"; Text = $text } }
    $testServerModule = @{ Name = "CGТестСервер"; Client = "false"; Server = "true"; Call = "true"; Text = $testServer }

    Write-Host "Variant 'client': base created by samples\1c\deploy.ps1, component on the client, first-run activation form..."
    $ib = New-VariantBase "client" @((& $testClientModule $clientScenario), $testServerModule) (Get-AppHook "") @() "" -Deploy
    Invoke-Scenario "client" $ib 22 $true
    # Конфигурацию с чужими объектами (здесь — тестовые модули) скрипт развёртывания не меняет
    $refused = $false
    try { & (Join-Path $samples "deploy.ps1") -Connection "File=`"$ib`";" -Platform $Platform -Component (Join-Path $dist "CodeGuard.zip") | Out-Null }
    catch { $refused = $_.Exception.Message -match "другие объекты" }
    Check "[client] deploy.ps1 refuses a configuration with other objects" $refused
    Remove-TestCert

    Write-Host "Variant 'server': component on the 1C server, lease survives server calls..."
    $appModule = (Get-Sample "server\МодульУправляемогоПриложения.bsl").Replace("Процедура ПриНачалеРаботыСистемы()", "Процедура ПриНачалеРаботыСистемыОбразца()")
    $sessionParameters = @("АрендаCodeGuard", "ПродуктCodeGuard", "ИмяОбработкиCodeGuard")
    $testServerSessionModule = @{ Name = "CGТестСервер"; Client = "false"; Server = "true"; Call = "true"
        Text = ($testServer + $testServerSession + "`r`n" + (Get-Sample "server\МодульОбъектаЗащищеннойОбработки.bsl")) }
    $ib = New-VariantBase "server" @(
        @{ Name = "CodeGuardСервер"; Client = "false"; Server = "true"; Call = "true"; Text = (Get-Sample "server\CodeGuardСервер.bsl") },
        @{ Name = "CodeGuardВызовСервера"; Client = "false"; Server = "true"; Call = "true"; Text = $serverCall },
        (& $testClientModule $serverScenario), $testServerSessionModule) `
        ($appModule + (Get-AppHook "ПриНачалеРаботыСистемыОбразца();")) $sessionParameters (Get-Sample "server\МодульСеанса.bsl")
    Invoke-Scenario "server" $ib 17 $false
    Remove-TestCert

    Write-Host "Variant 'hybrid': base created by samples\1c\deploy.ps1 -Variant hybrid, first-run form, lease renewed and returned by the client..."
    $ib = New-VariantBase "hybrid" @((& $testClientModule $hybridScenario), $testServerSessionModule) (Get-AppHook "") @() "" -Deploy -DeployVariant hybrid
    Invoke-Scenario "hybrid" $ib 15 $true
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Remove-TestCert
}

Write-Host ""
if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "1C samples (thin client: client, server and hybrid variants) OK" -ForegroundColor Green
exit 0
