# Сквозной тест сервера лицензий (взаимный TLS): выдача продукта и лимит подключений.
#   Продукт Secret.epf зашифрован на сертификат сервера и лежит в products\Secret.cgp.
#   licenses.json: лицензия по KeyId клиентского сертификата, maxConnections = 1.
#   В 1С компонента получает продукт у сервера по взаимному TLS:
#     — первый ИзвлечьДанные берёт аренду (1/1) и получает продукт как ДвоичныеДанные — успех, АрендаАктивна = Истина;
#     — второй ИзвлечьДанные (другой ИдентификаторКлиента) — отказ «превышен лимит»;
#     — после ОсвободитьЛицензию у первого второй проходит;
#     — поддельный сервер с другим сертификатом отвергается пиннингом.
# Сервер поднимается на localhost на время теста; клиентский сертификат удаляется после.
param(
    [string]$Platform = "C:\Program Files\1cv8\8.3.27.2214\bin\1cv8.exe",
    [int]$Port = 19774
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$null = & (Join-Path $root "test\keys\ensure-test-key.ps1")   # тестовый ключ производителя (локальный, не в git)
$out = Join-Path $PSScriptRoot "out"
$ib = Join-Path $out "ib"
$src = Join-Path $out "src"
$dist = Join-Path $out "dist"
$products = Join-Path $out "products"
$log = Join-Path $out "result.txt"
$secret = Join-Path $out "Secret.epf"
$pfx = Join-Path $out "user.pfx"
$serverCer = Join-Path $out "server.cer"
# Пароли тестовых PFX — случайные на каждый прогон: литералов паролей в репозитории нет
$password = [guid]::NewGuid().ToString("N")
$serverPassword = [guid]::NewGuid().ToString("N")
$subject = "CN=CodeGuard Lease Test"
$futureIso = (Get-Date).AddYears(1).ToString('yyyy-MM-dd')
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

function Remove-TestCert {
    $certs = @(Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq $subject })
    foreach ($cert in $certs) { Remove-Item $cert.PSPath -Force -ErrorAction SilentlyContinue }
}

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $ib, (Join-Path $src "Secret\Ext"), $products | Out-Null

$server = $null
$rogue = $null
try {
    Remove-TestCert

    Write-Host "Creating infobase..."
    Run1C @("CREATEINFOBASE", "File=`"$ib`"", "/DisableStartupDialogs") | Out-Null

    $module = "Функция Контрольная(Значение) Экспорт`n`tВозврат Значение * 15;`nКонецФункции"
    [System.IO.File]::WriteAllText((Join-Path $src "Secret.xml"), (ProcessorXml "Secret"), $utf8Bom)
    [System.IO.File]::WriteAllText((Join-Path $src "Secret\Ext\ObjectModule.bsl"), $module, $utf8Bom)

    Write-Host "Building Secret.epf..."
    Run1C @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/LoadExternalDataProcessorOrReportFromFiles", "`"$(Join-Path $src 'Secret.xml')`"", "`"$secret`"") | Out-Null

    Write-Host "Building tools..."
    dotnet build (Join-Path $root "tools\CodeGuard.Pack") -c Release -nologo -v q | Out-Null
    # Сервер публикуется как NativeAOT (нативный exe, .NET на машине не требуется)
    dotnet publish (Join-Path $root "tools\CodeGuard.LicenseServer") -c Release -nologo -v q "-p:SkipSigning=true" "-p:VendorPublicKeyFile=$(Join-Path $root 'test\keys\vendor-test.pub')" | Out-Null
    $pack = Join-Path $root "tools\CodeGuard.Pack\bin\Release\net10.0\CodeGuard.Pack.exe"
    $serverExe = Join-Path $root "tools\CodeGuard.LicenseServer\bin\Release\net10.0\win-x64\publish\CodeGuard.LicenseServer.exe"

    # Клиентский сертификат (лицензиату) — из его KeyId строится лицензия
    $ncOut = & $pack newcert --out (Join-Path $out "user") --usage client --subject $subject --password $password
    if ($LASTEXITCODE -ne 0) { throw "newcert (client) failed" }
    $keyId = ([regex]::Match(($ncOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
    Write-Host "client KeyId = $keyId"

    # Дополнительные клиенты: без лицензии, с лицензией на другой продукт, с истёкшей лицензией
    $extraKeyIds = @{}
    foreach ($name in "stranger", "other", "old") {
        $o = & $pack newcert --out (Join-Path $out $name) --usage client --subject $subject --password $password
        if ($LASTEXITCODE -ne 0) { throw "newcert ($name) failed" }
        $extraKeyIds[$name] = ([regex]::Match(($o -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
    }

    # Сертификат сервера (TLS + шифрование продуктов) и «поддельный» сервер с другим сертификатом
    $serverOut = & $pack newcert --out (Join-Path $out "server") --usage server --password $serverPassword
    if ($LASTEXITCODE -ne 0) { throw "newcert (server) failed" }
    & $pack newcert --out (Join-Path $out "rogue") --usage server --password $serverPassword | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "newcert (rogue) failed" }

    # Продукт: шифруется на сертификат сервера, кладётся в products\Secret.cgp
    & $pack pack --in $secret --out (Join-Path $products "Secret.cgp") --server-cert $serverCer
    if ($LASTEXITCODE -ne 0) { throw "pack failed" }

    # Компонента: защищаемых данных внутри нет
    dotnet publish (Join-Path $root "CodeGuard.csproj") -c Release -nologo -v q "-p:DistDir=$dist" "-p:SkipSigning=true"
    if ($LASTEXITCODE -ne 0) { throw "publish failed" }
    $dll = Join-Path $dist "CodeGuard.dll"

    # licenses.json: лицензия по KeyId клиента, лимит 1
    $serverLic = Join-Path $out "licenses.json"
    $pastIso = (Get-Date).AddDays(-1).ToString('yyyy-MM-dd')
    $licObj = @{ licenses = @(
        @{ keyId = $keyId; licensedTo = "Lease Test"; expires = $futureIso; maxConnections = 1 },
        @{ keyId = $extraKeyIds["other"]; licensedTo = "Other Product"; maxConnections = 0; products = @("Other") },
        @{ keyId = $extraKeyIds["old"]; licensedTo = "Expired"; expires = $pastIso; maxConnections = 0 }
    ) }
    ($licObj | ConvertTo-Json -Depth 5) | Set-Content -Path $serverLic -Encoding UTF8
    # Сервер принимает только licenses.json, подписанный производителем для KeyId его сертификата
    $serverKeyId = ([regex]::Match(($serverOut -join "`n"), 'KeyId=([0-9A-Fa-f]+)')).Groups[1].Value
    & $pack sign-licenses --in $serverLic --key (Join-Path $root "test\keys\vendor-test.key") --server-keyid $serverKeyId --yes 1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sign-licenses failed" }

    Write-Host "Starting mutual-TLS license server on port $Port..."
    $srvOut = Join-Path $out "server.log"
    $server = Start-Process -FilePath $serverExe -ArgumentList @("--licenses", "`"$serverLic`"", "--products", "`"$products`"",
        "--port", "$Port", "--ttl", "300", "--cert", "`"$(Join-Path $out 'server.pfx')`"", "--cert-password", $serverPassword, "--state", "`"$(Join-Path $out 'state-main')`"") `
        -PassThru -NoNewWindow -RedirectStandardOutput $srvOut
    Start-Sleep -Seconds 2
    if ($server.HasExited) { Get-Content $srvOut | Write-Host; throw "license server exited" }

    # «Поддельный» сервер — TLS с ДРУГИМ сертификатом; пиннинг по server.cer из параметра должен его отвергнуть
    $roguePort = $Port + 1
    Write-Host "Starting rogue TLS server (different cert) on port $roguePort..."
    $rogueOut = Join-Path $out "rogue.log"
    $rogue = Start-Process -FilePath $serverExe -ArgumentList @("--licenses", "`"$serverLic`"", "--products", "`"$products`"",
        "--port", "$roguePort", "--ttl", "300", "--cert", "`"$(Join-Path $out 'rogue.pfx')`"", "--cert-password", $serverPassword, "--state", "`"$(Join-Path $out 'state-rogue')`"") `
        -PassThru -NoNewWindow -RedirectStandardOutput $rogueOut
    Start-Sleep -Seconds 1

    $addr = "127.0.0.1:$Port"
    $rogueAddr = "127.0.0.1:$roguePort"
    $test = @"
// Продукт приходит как ДвоичныеДанные. Толстый клиент (обычное приложение) создаёт обработку только из файла —
// ВнешниеОбработки.Подключить здесь адрес временного хранилища не принимает, — поэтому код сам пишет временный
// файл и сразу удаляет его после создания объекта
Function CreateProduct(Data)
	ИмяФайла = ПолучитьИмяВременногоФайла("epf");
	Data.Записать(ИмяФайла);
	Обработка = ВнешниеОбработки.Создать(ИмяФайла, False);
	УдалитьФайлы(ИмяФайла);
	Return Обработка;
EndFunction

Procedure RunTests() Export
	Log = New TextWriter("$log", TextEncoding.UTF8);
	Try
		AttachAddIn("$dll", "CG", AddInType.Native);

		G1 = New("AddIn.CG.CodeGuard");
		G1.СерверЛицензий = "$addr";
		G1.Продукт = "Secret";
		P1 = G1.ИзвлечьДанные("$serverCer", "$pfx", "$password");
		If P1 <> Undefined And G1.АрендаАктивна = True Then
			Log.WriteLine("[ OK ] first ИзвлечьДанные acquires lease (1/1), file=" + G1.ИмяФайла);
			Обр = CreateProduct(P1);
			Log.WriteLine(?(Обр.Контрольная(2) = 30, "[ OK ] received processor works (Контрольная(2) = 30)", "[FAIL] received processor returns wrong value"));
			Log.WriteLine(?(G1.ЛицензияВыдана = "Lease Test" And G1.МаксимумПодключений = 1, "[ OK ] license terms come from server", "[FAIL] license terms: " + G1.ЛицензияВыдана));
		Else
			Log.WriteLine("[FAIL] first ИзвлечьДанные: " + G1.ПоследняяОшибка);
		EndIf;

		G2 = New("AddIn.CG.CodeGuard");
		G2.СерверЛицензий = "$addr";
		G2.Продукт = "Secret";
		P2 = G2.ИзвлечьДанные("$serverCer", "$pfx", "$password");
		If P2 = Undefined And StrFind(G2.ПоследняяОшибка, "лимит") > 0 Then
			Log.WriteLine("[ OK ] second ИзвлечьДанные denied by limit");
		Else
			Log.WriteLine("[FAIL] second ИзвлечьДанные not denied: path=" + P2 + " err=" + G2.ПоследняяОшибка);
		EndIf;

		G1.ОсвободитьЛицензию();
		Log.WriteLine(?(G1.АрендаАктивна = False, "[ OK ] release clears lease", "[FAIL] lease still active after release"));

		P3 = G2.ИзвлечьДанные("$serverCer", "$pfx", "$password");
		If P3 <> Undefined And G2.АрендаАктивна = True Then
			Log.WriteLine("[ OK ] after release second ИзвлечьДанные succeeds");
		Else
			Log.WriteLine("[FAIL] after release: " + G2.ПоследняяОшибка);
		EndIf;

		Log.WriteLine(?(G2.ПродлитьЛицензию() = True, "[ OK ] renew keeps lease", "[FAIL] renew failed"));
		G2.ОсвободитьЛицензию();

		// Поддельный TLS-сервер с другим сертификатом: пиннинг по server.cer должен его отвергнуть
		G3 = New("AddIn.CG.CodeGuard");
		G3.СерверЛицензий = "$rogueAddr";
		G3.Продукт = "Secret";
		P4 = G3.ИзвлечьДанные("$serverCer", "$pfx", "$password");
		If P4 = Undefined And StrFind(G3.ПоследняяОшибка, "TLS") > 0 Then
			Log.WriteLine("[ OK ] rogue TLS server rejected by pinning");
		Else
			Log.WriteLine("[FAIL] rogue server not rejected: path=" + P4 + " err=" + G3.ПоследняяОшибка);
		EndIf;

		// Сценарий сервера 1С: сертификат уже установлен, Ключ не передаётся — берётся ОтпечатокСертификата
		G4 = New("AddIn.CG.CodeGuard");
		G4.СерверЛицензий = "$addr";
		G4.Продукт = "Secret";
		G4.ОтпечатокСертификата = G1.ОтпечатокСертификата;
		P5 = G4.ИзвлечьДанные("$serverCer");
		If G1.ОтпечатокСертификата <> "" And P5 <> Undefined Then
			Log.WriteLine("[ OK ] installed cert used by thumbprint (no PFX)");
		Else
			Log.WriteLine("[FAIL] thumbprint: tp=" + G1.ОтпечатокСертификата + " err=" + G4.ПоследняяОшибка);
		EndIf;
		G4.ОсвободитьЛицензию();

		G5 = New("AddIn.CG.CodeGuard");
		G5.СерверЛицензий = "$addr";
		G5.Продукт = "Secret";
		P6 = G5.ИзвлечьДанные("$serverCer", "$(Join-Path $out 'stranger.pfx')", "$password");
		Log.WriteLine(?(P6 = Undefined And StrFind(G5.ПоследняяОшибка, "Нет лицензии") > 0, "[ OK ] unlicensed client denied", "[FAIL] unlicensed: " + G5.ПоследняяОшибка));
		P7 = G5.ИзвлечьДанные("$serverCer", "$(Join-Path $out 'other.pfx')", "$password");
		Log.WriteLine(?(P7 = Undefined And StrFind(G5.ПоследняяОшибка, "не распространяется") > 0, "[ OK ] license for another product denied", "[FAIL] product scope: " + G5.ПоследняяОшибка));
		P8 = G5.ИзвлечьДанные("$serverCer", "$(Join-Path $out 'old.pfx')", "$password");
		Log.WriteLine(?(P8 = Undefined And StrFind(G5.ПоследняяОшибка, "истёк") > 0, "[ OK ] expired license denied", "[FAIL] expired: " + G5.ПоследняяОшибка));
		G5.Продукт = "Missing";
		P9 = G5.ИзвлечьДанные("$serverCer", "$pfx", "$password");
		Log.WriteLine(?(P9 = Undefined And StrFind(G5.ПоследняяОшибка, "не найден") > 0, "[ OK ] unknown product denied", "[FAIL] unknown product: " + G5.ПоследняяОшибка));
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

    Write-Host "Running verification processor in 1C..."
    Run1C @("DESIGNER", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/LoadExternalDataProcessorOrReportFromFiles", "`"$(Join-Path $src 'Test.xml')`"", "`"$(Join-Path $out 'Test.epf')`"") | Out-Null
    Run1C @("ENTERPRISE", "/F", "`"$ib`"", "/DisableStartupDialogs", "/DisableStartupMessages",
        "/DisableUnsafeActionProtection", "/RunModeOrdinaryApplication", "/Execute", "`"$(Join-Path $out 'Test.epf')`"") 120 | Out-Null

    Write-Host ""
    Write-Host "=== Mutual-TLS lease scenario (1C:Enterprise) ==="
    $fail = 0
    if (Test-Path $log) {
        Get-Content $log -Encoding UTF8 | ForEach-Object { Write-Host $_; if ($_ -match "\[FAIL\]") { $fail++ } }
    } else {
        Write-Host "[FAIL] result.txt not written" -ForegroundColor Red; $fail++
    }

    Write-Host ""
    if ($fail -gt 0) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
    Write-Host "Mutual-TLS lease scenario OK" -ForegroundColor Green
    exit 0
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    if ($rogue -and -not $rogue.HasExited) { Stop-Process -Id $rogue.Id -Force }
    Remove-TestCert
}
