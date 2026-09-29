<#
.SYNOPSIS
    Создаёт в пустой информационной базе 1С всё для лицензирования CodeGuard: вариант «компонента на клиенте»
    или гибридный (продукт на сервере 1С, аренда на клиенте).

.DESCRIPTION
    Выгружает конфигурацию базы в файлы, добавляет объекты образца samples\1c и загружает обратно с обновлением
    конфигурации базы данных:
      - общий макет CodeGuard — внешняя компонента (dist\CodeGuard.zip);
      - константы АдресСервераЛицензий, СертификатСервераЛицензий, ОтпечатокКлючаЛицензии;
      - общие модули: CodeGuardВызовСервера (сервер, вызов сервера) и
          client — CodeGuardКлиент (клиент);
          hybrid — CodeGuardГибридКлиент (клиент), CodeGuardСервер (сервер, вызов сервера);
      - hybrid: параметры сеанса АрендаCodeGuard, ПродуктCodeGuard, ИмяОбработкиCodeGuard и модуль сеанса;
      - общая форма АктивацияЛицензииCodeGuard — открывается сама при первом запуске (в гибридном варианте —
        и если ключа нет на сервере 1С или на рабочем месте) и ставит ключ туда, где его нет;
      - общие команды АктивироватьЛицензию и ОткрытьЗащищеннуюОбработку в подсистеме Лицензирование;
      - модуль управляемого приложения: лицензия сеанса при запуске, продление, возврат при выходе.
    Имя продукта (-Product) подставляется в функцию ПродуктКонфигурации() клиентского модуля.
    Повторный запуск обновляет модули, форму и компоненту; объекты сохраняют свои идентификаторы, константы —
    значения. Конфигурацию с другими объектами скрипт не меняет: база должна быть пустой или развёрнутой им же
    (тем же вариантом).

.EXAMPLE
    .\deploy.ps1 -Connection 'Srvr="localhost";Ref="lic_client";'

.EXAMPLE
    .\deploy.ps1 -Connection 'Srvr="localhost";Ref="lic_hybrid";' -Variant hybrid -Product ProtectedMethods

.EXAMPLE
    .\deploy.ps1 -Connection 'File="C:\Bases\LicTest";' -Component ..\..\test\samples\out\dist\CodeGuard.zip
#>
param(
    [Parameter(Mandatory)][string]$Connection,   # строка соединения с базой: Srvr=…;Ref=… или File=…
    [ValidateSet("client", "hybrid")][string]$Variant = "client",   # client — компонента на клиенте; hybrid — продукт на сервере 1С
    [string]$Product = "Secret",                  # продукт на сервере лицензий: имя файла .cgp без расширения
    [string]$Platform = "C:\Program Files\1cv8\8.3.27.2214\bin\1cv8.exe",   # версия — как у сервера 1С
    [string]$Component                            # CodeGuard.zip; по умолчанию dist\CodeGuard.zip
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $Component) { $Component = Join-Path $root "dist\CodeGuard.zip" }
if (-not (Test-Path $Component)) { throw "Нет $Component — соберите компоненту: dotnet publish CodeGuard.csproj -c Release" }
if (-not (Test-Path $Platform)) { throw "Не найдена платформа 1С: $Platform" }
if ($Product -notmatch '^[\p{L}\p{Nd}._-]{1,128}$' -or $Product.Trim('.') -eq '') { throw "Недопустимое имя продукта: $Product" }
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$hybrid = $Variant -eq "hybrid"
$dir = if ($hybrid) { "hybrid\" } else { "" }   # модули, у которых в гибридном варианте своя версия
$clientModule = if ($hybrid) { "CodeGuardГибридКлиент" } else { "CodeGuardКлиент" }

# Srvr="host";Ref="base"  →  /S host\base;  File="path"  →  /F path
function Get-IbArguments([string]$text) {
    $pairs = @{}
    foreach ($m in [regex]::Matches($text, '(\w+)\s*=\s*"?([^";]*)"?')) { $pairs[$m.Groups[1].Value.ToLowerInvariant()] = $m.Groups[2].Value }
    if ($pairs["srvr"] -and $pairs["ref"]) { return @("/S", "`"$($pairs['srvr'])\$($pairs['ref'])`"") }
    if ($pairs["file"]) { return @("/F", "`"$($pairs['file'])`"") }
    throw "Не разобрана строка соединения: $text (ожидается Srvr=…;Ref=… или File=…)"
}

$ibArguments = Get-IbArguments $Connection
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("CodeGuard.Deploy-" + [guid]::NewGuid().ToString("N"))
$cfg = Join-Path $work "cfg"

function Invoke-Designer([string]$step, [string[]]$arguments, [int]$timeoutSec = 900) {
    Write-Host "$step..."
    $log = Join-Path $work "designer.log"
    Remove-Item $log -ErrorAction SilentlyContinue
    $all = @("DESIGNER") + $ibArguments + @("/DisableStartupDialogs", "/DisableStartupMessages") + $arguments + @("/Out", "`"$log`"")
    $p = Start-Process -FilePath $Platform -ArgumentList $all -PassThru -NoNewWindow
    $null = $p.Handle
    if (-not $p.WaitForExit($timeoutSec * 1000)) { Stop-Process -Id $p.Id -Force; throw "$step — конфигуратор не ответил за $timeoutSec с" }
    $text = (Get-Content $log -Encoding UTF8 -ErrorAction SilentlyContinue) -join "`n"
    if ($p.ExitCode -ne 0) { throw "$step — ошибка (код $($p.ExitCode)):`n$text" }
    if ($text.Trim()) { Write-Host $text.Trim() }
}

function Get-Sample([string]$file) {
    return [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot $file), [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
}

function Write-Bom([string]$path, [string]$text) {
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    [System.IO.File]::WriteAllText($path, $text, $utf8Bom)
}

function Get-Synonym([string]$text) { return "<Synonym><v8:item><v8:lang>ru</v8:lang><v8:content>$text</v8:content></v8:item></Synonym>" }

# Продукт конфигурации — в функцию ПродуктКонфигурации() клиентского модуля
function Set-Product([string]$text) {
    $pattern = '(Функция ПродуктКонфигурации\(\) Экспорт\s*Возврат ")[^"]*(";)'
    if ($text -notmatch $pattern) { throw "В модуле $clientModule нет функции ПродуктКонфигурации()" }
    return [regex]::Replace($text, $pattern, "`${1}$Product`${2}")
}

# Описание объекта. Уже существующий объект (повторное развёртывание) сохраняет свой uuid: по нему база
# связывает объект с данными, новый uuid означал бы удаление объекта и создание другого.
function Write-Object([string]$folder, [string]$name, [scriptblock]$body) {
    $path = Join-Path $cfg "$folder\$name.xml"
    $uuid = [guid]::NewGuid().ToString()
    if (Test-Path $path) {
        $uuid = ([regex]::Match([System.IO.File]::ReadAllText($path), '<\w+ uuid="([0-9a-f\-]{36})"')).Groups[1].Value
    }
    Write-Bom $path ($script:header + "`r`n" + (& $body $uuid) + "`r`n</MetaDataObject>`r`n")
}

$stringType = "<v8:Type>xs:string</v8:Type><v8:StringQualifiers><v8:Length>{0}</v8:Length><v8:AllowedLength>Variable</v8:AllowedLength></v8:StringQualifiers>"

# Объекты образца в порядке типов выгрузки конфигурации
$objects = New-Object System.Collections.Generic.List[hashtable]
$objects.Add(@{ Type = "Subsystem"; Name = "Лицензирование" })
if ($hybrid) {
    foreach ($name in @("АрендаCodeGuard", "ПродуктCodeGuard", "ИмяОбработкиCodeGuard")) { $objects.Add(@{ Type = "SessionParameter"; Name = $name }) }
}
$objects.Add(@{ Type = "CommonTemplate"; Name = "CodeGuard" })
$objects.Add(@{ Type = "CommonModule"; Name = $clientModule; Client = "true"; Server = "false"; Call = "false"; File = "$dir$clientModule.bsl" })
$objects.Add(@{ Type = "CommonModule"; Name = "CodeGuardВызовСервера"; Client = "false"; Server = "true"; Call = "true"; File = "CodeGuardВызовСервера.bsl" })
if ($hybrid) {
    $objects.Add(@{ Type = "CommonModule"; Name = "CodeGuardСервер"; Client = "false"; Server = "true"; Call = "true"; File = "server\CodeGuardСервер.bsl" })
}
$objects.Add(@{ Type = "CommonCommand"; Name = "АктивироватьЛицензию"; Synonym = "Активация лицензии"; File = "$($dir)КомандаАктивироватьЛицензию.bsl"
    ToolTip = "Настройка сервера лицензий и активация ключа" })
$objects.Add(@{ Type = "CommonCommand"; Name = "ОткрытьЗащищеннуюОбработку"; Synonym = "Защищённая обработка"; File = "$($dir)КомандаОткрытьЗащищеннуюОбработку.bsl"
    ToolTip = "Открыть продукт, полученный у сервера лицензий" })
$objects.Add(@{ Type = "Constant"; Name = "АдресСервераЛицензий"; Synonym = "Адрес сервера лицензий"; Value = ($stringType -f 100) })
$objects.Add(@{ Type = "Constant"; Name = "СертификатСервераЛицензий"; Synonym = "Сертификат сервера лицензий"; Value = "<v8:Type>v8:ValueStorage</v8:Type>" })
$objects.Add(@{ Type = "Constant"; Name = "ОтпечатокКлючаЛицензии"; Synonym = "Отпечаток ключа лицензии"; Value = ($stringType -f 40) })
$objects.Add(@{ Type = "CommonForm"; Name = "АктивацияЛицензииCodeGuard"; Synonym = "Активация лицензии" })
$ours = @($objects | ForEach-Object { "$($_.Type).$($_.Name)" })

New-Item -ItemType Directory -Force -Path $work | Out-Null
try {
    Invoke-Designer "Выгрузка конфигурации базы" @("/DumpConfigToFiles", "`"$cfg`"")

    $configPath = Join-Path $cfg "Configuration.xml"
    $configXml = [System.IO.File]::ReadAllText($configPath, [System.Text.Encoding]::UTF8)
    $script:header = ([regex]::Match($configXml, '<\?xml[^>]*\?>\s*<MetaDataObject[^>]*>')).Value
    $children = [regex]::Match($configXml, '<ChildObjects>(.*?)</ChildObjects>', "Singleline")
    $existing = @([regex]::Matches($children.Groups[1].Value, '<(\w+)>([^<]+)</\1>') | ForEach-Object { "$($_.Groups[1].Value).$($_.Groups[2].Value)" })
    $foreign = @($existing | Where-Object { $_ -notlike "Language.*" -and $ours -notcontains $_ })
    if ($foreign.Count -gt 0) {
        throw "В конфигурации базы есть другие объекты ($($foreign -join ', ')) — скрипт рассчитан на пустую базу (или развёрнутую им же вариантом $Variant). Добавьте объекты вручную по samples\1c\README.md."
    }
    $appModulePath = Join-Path $cfg "Ext\ManagedApplicationModule.bsl"
    if ((Test-Path $appModulePath) -and ([System.IO.File]::ReadAllText($appModulePath).Trim().Length -gt 0) -and
        -not ([System.IO.File]::ReadAllText($appModulePath) -match "ЗащитаCodeGuard")) {
        throw "В базе уже есть свой модуль управляемого приложения — добавьте в него фрагмент МодульУправляемогоПриложения.bsl вручную."
    }
    $sessionModulePath = Join-Path $cfg "Ext\SessionModule.bsl"
    if ($hybrid -and (Test-Path $sessionModulePath) -and ([System.IO.File]::ReadAllText($sessionModulePath).Trim().Length -gt 0) -and
        -not ([System.IO.File]::ReadAllText($sessionModulePath) -match "АрендаCodeGuard")) {
        throw "В базе уже есть свой модуль сеанса — добавьте в него фрагмент server\МодульСеанса.bsl вручную."
    }
    Write-Host ($(if ($existing.Count -gt 1) { "Обновление объектов CodeGuard ($Variant)..." } else { "Добавление объектов CodeGuard ($Variant) в пустую конфигурацию..." }))

    foreach ($o in $objects) {
        switch ($o.Type) {
            "Subsystem" {
                $content = ($objects | Where-Object { $_.Type -eq "CommonCommand" } |
                    ForEach-Object { "<xr:Item xsi:type=`"xr:MDObjectRef`">CommonCommand.$($_.Name)</xr:Item>" }) -join ""
                Write-Object "Subsystems" $o.Name { param($uuid) "<Subsystem uuid=`"$uuid`"><Properties><Name>$($o.Name)</Name>" +
                    (Get-Synonym "Лицензирование") + "<Comment/><IncludeHelpInContents>true</IncludeHelpInContents>" +
                    "<IncludeInCommandInterface>true</IncludeInCommandInterface><UseOneCommand>false</UseOneCommand><Explanation/><Picture/>" +
                    "<Content>$content</Content></Properties><ChildObjects/></Subsystem>" }
            }
            "SessionParameter" {
                Write-Object "SessionParameters" $o.Name { param($uuid) "<SessionParameter uuid=`"$uuid`"><Properties><Name>$($o.Name)</Name>" +
                    "<Synonym/><Comment/><Type>$($stringType -f 0)</Type></Properties></SessionParameter>" }
            }
            "CommonTemplate" {
                Write-Object "CommonTemplates" $o.Name { param($uuid) "<CommonTemplate uuid=`"$uuid`"><Properties><Name>$($o.Name)</Name>" +
                    (Get-Synonym "Компонента CodeGuard") + "<Comment/><TemplateType>AddIn</TemplateType></Properties></CommonTemplate>" }
                New-Item -ItemType Directory -Force -Path (Join-Path $cfg "CommonTemplates\$($o.Name)\Ext") | Out-Null
                Copy-Item $Component (Join-Path $cfg "CommonTemplates\$($o.Name)\Ext\Template.bin") -Force
            }
            "CommonModule" {
                Write-Object "CommonModules" $o.Name { param($uuid) "<CommonModule uuid=`"$uuid`"><Properties><Name>$($o.Name)</Name><Synonym/><Comment/>" +
                    "<Global>false</Global><ClientManagedApplication>$($o.Client)</ClientManagedApplication><Server>$($o.Server)</Server>" +
                    "<ExternalConnection>false</ExternalConnection><ClientOrdinaryApplication>$($o.Client)</ClientOrdinaryApplication>" +
                    "<ServerCall>$($o.Call)</ServerCall><Privileged>false</Privileged><ReturnValuesReuse>DontUse</ReturnValuesReuse>" +
                    "</Properties></CommonModule>" }
                $text = Get-Sample $o.File
                if ($o.Name -eq $clientModule) { $text = Set-Product $text }
                Write-Bom (Join-Path $cfg "CommonModules\$($o.Name)\Ext\Module.bsl") $text
            }
            "CommonCommand" {
                Write-Object "CommonCommands" $o.Name { param($uuid) "<CommonCommand uuid=`"$uuid`"><Properties><Name>$($o.Name)</Name>" +
                    (Get-Synonym $o.Synonym) + "<Comment/><Group>ActionsPanelTools</Group>" +
                    "<ToolTip><v8:item><v8:lang>ru</v8:lang><v8:content>$($o.ToolTip)</v8:content></v8:item></ToolTip>" +
                    "</Properties></CommonCommand>" }
                Write-Bom (Join-Path $cfg "CommonCommands\$($o.Name)\Ext\CommandModule.bsl") (Get-Sample $o.File)
            }
            "Constant" {
                # Существующую константу не переписываем: GeneratedType связывают её с таблицей значения в базе
                if (-not (Test-Path (Join-Path $cfg "Constants\$($o.Name).xml"))) {
                    $types = foreach ($t in @(@("ConstantManager", "Manager"), @("ConstantValueManager", "ValueManager"), @("ConstantValueKey", "ValueKey"))) {
                        "<xr:GeneratedType name=`"$($t[0]).$($o.Name)`" category=`"$($t[1])`"><xr:TypeId>$([guid]::NewGuid())</xr:TypeId><xr:ValueId>$([guid]::NewGuid())</xr:ValueId></xr:GeneratedType>"
                    }
                    Write-Object "Constants" $o.Name { param($uuid) "<Constant uuid=`"$uuid`"><InternalInfo>$($types -join '')</InternalInfo>" +
                        "<Properties><Name>$($o.Name)</Name>" + (Get-Synonym $o.Synonym) + "<Comment/><Type>$($o.Value)</Type></Properties></Constant>" }
                }
            }
            "CommonForm" {
                Write-Object "CommonForms" $o.Name { param($uuid) "<CommonForm uuid=`"$uuid`"><Properties><Name>$($o.Name)</Name>" +
                    (Get-Synonym $o.Synonym) + "<Comment/><FormType>Managed</FormType><IncludeHelpInContents>false</IncludeHelpInContents>" +
                    "<UsePurposes><v8:Value xsi:type=`"app:ApplicationUsePurpose`">PlatformApplication</v8:Value></UsePurposes>" +
                    "</Properties></CommonForm>" }
                # Версия формата формы — как у выгрузки этой платформы (в образце — 2.20, платформа 8.3.27)
                $form = Get-Sample "ФормаАктивацииЛицензии.xml"
                $formatVersion = ([regex]::Match($script:header, '<MetaDataObject [^>]*version="([\d.]+)"')).Groups[1].Value
                if ($formatVersion) { $form = [regex]::Replace($form, '(<Form [^>]*version=")[\d.]+(")', "`${1}$formatVersion`${2}") }
                Write-Bom (Join-Path $cfg "CommonForms\$($o.Name)\Ext\Form.xml") $form
                Write-Bom (Join-Path $cfg "CommonForms\$($o.Name)\Ext\Form\Module.bsl") (Get-Sample "$($dir)ФормаАктивацииЛицензии.bsl")
            }
        }
    }
    Write-Bom $appModulePath (Get-Sample "$($dir)МодульУправляемогоПриложения.bsl")
    if ($hybrid) { Write-Bom $sessionModulePath (Get-Sample "server\МодульСеанса.bsl") }

    # Состав конфигурации: языки базы и объекты образца
    $languages = ($existing | Where-Object { $_ -like "Language.*" } | ForEach-Object { "<Language>$($_.Substring(9))</Language>" }) -join ""
    $list = $languages + (($objects | ForEach-Object { "<$($_.Type)>$($_.Name)</$($_.Type)>" }) -join "")
    $configXml = $configXml.Substring(0, $children.Index) + "<ChildObjects>$list</ChildObjects>" + $configXml.Substring($children.Index + $children.Length)
    [System.IO.File]::WriteAllText($configPath, $configXml, $utf8Bom)
    Remove-Item (Join-Path $cfg "ConfigDumpInfo.xml") -ErrorAction SilentlyContinue   # полная загрузка

    Invoke-Designer "Загрузка конфигурации и обновление базы данных" @("/LoadConfigFromFiles", "`"$cfg`"", "/UpdateDBCfg") 1800
    Invoke-Designer "Синтаксический контроль (тонкий клиент, сервер)" @("/CheckModules", "-ThinClient", "-Server")
}
finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Готово: вариант $Variant, продукт $Product ($clientModule.ПродуктКонфигурации())." -ForegroundColor Green
Write-Host "При первом запуске (1cv8c) откроется форма «Активация лицензии»: адрес и server.cer сервера лицензий, файл ключа (PFX) и пароль." -ForegroundColor Green
if ($hybrid) {
    Write-Host "Ключ ставится на сервер 1С и на рабочее место. PFX и пароль идут на сервер 1С по соединению клиента с кластером," -ForegroundColor Yellow
    Write-Host "которое по умолчанию не шифруется: первую активацию делайте с клиента на машине сервера 1С." -ForegroundColor Yellow
}
