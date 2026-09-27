using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CodeGuard.LicenseServer;
using CodeGuard.LicenseServer.Licensing;

if (args.Contains("--selftest"))
    return SelfTest.Run();

// Какой ключ производителя встроен в этот exe (сверка с отпечатком из sign-licenses / verify-licenses)
if (args.Contains("--vendor-key"))
{
    using var embedded = VendorKey.Load();
    Console.WriteLine("Ключ производителя (встроенный): " + VendorKey.Fingerprint(embedded));
    return 0;
}

var licensesPath = GetOption(args, "--licenses") ?? Path.Combine(AppContext.BaseDirectory, "licenses.json");
var productsPath = GetOption(args, "--products") ?? Path.Combine(AppContext.BaseDirectory, "products");
var ttl = ParseSeconds(GetOption(args, "--ttl"), TimeSpan.FromMinutes(2));
var port = int.TryParse(GetOption(args, "--port"), out var p) && p is > 0 and < 65536 ? p : 9773;
var bindAny = args.Contains("--bind-any");
var maxTotal = int.TryParse(GetOption(args, "--max-connections"), out var mt) && mt > 0 ? mt : 500;
var maxPerAddress = int.TryParse(GetOption(args, "--max-per-address"), out var mpa) && mpa > 0 ? mpa : 50;

if (!Directory.Exists(productsPath))
    return Fail("Каталог продуктов не найден: " + productsPath);

// Сертификат сервера: TLS и расшифровка продуктов
X509Certificate2 certificate;
try
{
    var thumbprint = GetOption(args, "--cert-thumbprint");
    var pfxPath = GetOption(args, "--cert");
    if (thumbprint != null)
        certificate = ServerCertificate.FromStore(thumbprint);
    else if (pfxPath != null)
        certificate = ServerCertificate.FromPfx(pfxPath,
            GetOption(args, "--cert-password") ?? Environment.GetEnvironmentVariable("CODEGUARD_CERT_PASSWORD") ?? string.Empty);
    else
        return Fail("Укажите сертификат сервера: --cert <server.pfx> [--cert-password <п>] или --cert-thumbprint <отпечаток>");
}
catch (Exception ex)
{
    return Fail("Ошибка загрузки сертификата сервера: " + ex.Message);
}

// Лицензии принимаются только подписанными производителем и выпущенными для ключа этого сервера
ECDsa vendorKey;
try
{
    vendorKey = VendorKey.Load();
}
catch (Exception ex)
{
    return Fail("Ошибка загрузки ключа производителя: " + ex.Message);
}

var serverKeyId = Convert.ToHexString(CodeGuard.Protection.PayloadFormat.KeyIdOf(certificate));

// Один экземпляр на ключ сервера: второй процесс с тем же ключом удвоил бы доступные подключения
using var instance = SingleInstance.TryAcquire(serverKeyId, out var instanceError);
if (instance == null)
    return Fail(instanceError!);

// Устойчивое состояние: наибольшая принятая версия файла лицензий (откат) и последнее время (перевод часов)
var stateDir = GetOption(args, "--state") ?? ServerState.DefaultDirectory;
ServerState state;
try
{
    state = ServerState.Load(stateDir, serverKeyId, certificate, DateTimeOffset.UtcNow, out var stateNote);
    if (stateNote != null)
        Console.Error.WriteLine("Состояние сервера: " + stateNote);
}
catch (Exception ex)
{
    return Fail("Ошибка состояния сервера: " + ex.Message);
}

var catalog = new LicenseCatalog(licensesPath, vendorKey, serverKeyId, state);

var options = new LicenseServerOptions
{
    LicensesPath = licensesPath, LeaseTtl = ttl, Port = port, BindAny = bindAny,
    MaxConnectionsTotal = maxTotal, MaxConnectionsPerAddress = maxPerAddress,
    ServerKeyId = serverKeyId, VendorKeyFingerprint = VendorKey.Fingerprint(vendorKey),
};
var products = new ProductCatalog(productsPath, certificate);

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "CodeGuard License Server");
builder.Services.AddSingleton(options);
builder.Services.AddSingleton(state);
builder.Services.AddSingleton(catalog);
builder.Services.AddSingleton(products);
builder.Services.AddSingleton(certificate);
builder.Services.AddSingleton(sp => new LeaseManager(sp.GetRequiredService<LicenseCatalog>(), options.LeaseTtl));
builder.Services.AddHostedService<LeaseSweeper>();
builder.Services.AddHostedService<LicenseListenerService>();

builder.Build().Run();
return 0;

static int Fail(string message)
{
    Console.Error.WriteLine(message);
    return 2;
}

static string? GetOption(string[] args, string name)
{
    var index = Array.IndexOf(args, name);
    return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
}

static TimeSpan ParseSeconds(string? value, TimeSpan fallback) =>
    int.TryParse(value, out var seconds) && seconds > 0 ? TimeSpan.FromSeconds(seconds) : fallback;
