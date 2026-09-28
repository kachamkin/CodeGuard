using System.Security.Cryptography.X509Certificates;
using CodeGuard.Native;

// Компонента работает только под Windows (Native API 1С, Win32-диалог, хранилище сертификатов, ACL)
[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace CodeGuard;

/// <summary>
/// Объект "AddIn.&lt;ИД&gt;.CodeGuard" — клиент сервера лицензий.
///
///   Строка Извлечь/Extract(СертификатСервера, Ключ = "", Пароль = "")
///   ДвоичныеДанные ИзвлечьДанные/ExtractData(СертификатСервера, Ключ = "", Пароль = "") — то же, без файла на диске
///
/// Запрашивает у сервера (СерверЛицензий) продукт (Продукт) по взаимному TLS, пишет полученный файл
/// во временный каталог и возвращает путь; пустая строка — ошибка (ПоследняяОшибка).
/// СертификатСервера — .cer сервера (ДвоичныеДанные, путь или Base64): сервер обязан предъявить именно его.
/// Ключ — PFX клиента (ДвоичныеДанные, путь или Base64) либо отпечаток установленного сертификата;
/// пусто — берётся отпечаток из свойства ОтпечатокСертификата.
///
/// Аренда может пережить объект (серверный вызов 1С): ОсвобождатьПриУничтожении = Ложь, ИдентификаторАренды
/// сохраняется (например, в параметре сеанса), а следующий объект берёт её через ПодхватитьАренду и продлевает
/// или освобождает.
/// </summary>
public sealed partial class CodeGuardAddIn : AddInObject
{
    private static readonly PropDef[] s_props =
    {
        new("Version", "Версия"),
        new("LastError", "ПоследняяОшибка"),
        new("Cancelled", "Отменено"),
        new("FileName", "ИмяФайла"),
        new("LicenseExpires", "ЛицензияДействуетДо"),
        new("MaxConnections", "МаксимумПодключений"),
        new("LicensedTo", "ЛицензияВыдана"),
        new("LicenseServer", "СерверЛицензий", Writable: true),
        new("ClientId", "ИдентификаторКлиента", Writable: true),
        new("LeaseActive", "АрендаАктивна"),
        new("Product", "Продукт", Writable: true),
        new("Thumbprint", "ОтпечатокСертификата", Writable: true),
        new("LeaseId", "ИдентификаторАренды"),
        new("ReleaseOnDestroy", "ОсвобождатьПриУничтожении", Writable: true),
    };

    private static readonly MethodDef[] s_methods =
    {
        new("Extract", "Извлечь", 3, HasRetVal: true, Defaults: new object?[] { null, "", "" }),
        new("RenewLease", "ПродлитьЛицензию", 0, HasRetVal: true),
        new("ReleaseLease", "ОсвободитьЛицензию", 0, HasRetVal: true),
        new("AttachLease", "ПодхватитьАренду", 2, HasRetVal: true),
        new("ExtractData", "ИзвлечьДанные", 3, HasRetVal: true, Defaults: new object?[] { null, "", "" }),
    };

    private string _lastError = string.Empty;
    private bool _cancelled;
    private string _fileName = string.Empty;
    private DateOnly? _expires;
    private int _maxConnections;
    private string _licensedTo = string.Empty;

    private string _licenseServer = string.Empty;
    private string _clientId = Environment.MachineName + "/" + Guid.NewGuid().ToString("N");
    private string _product = string.Empty;
    private string _thumbprint = string.Empty;
    private bool _releaseOnDestroy = true;

    // Действующая аренда и сертификаты, с которыми она получена (нужны для продления и освобождения)
    private string? _leaseId;
    private string? _leaseServer;
    private X509Certificate2? _leaseServerCertificate;
    private X509Certificate2? _leaseClientCertificate;

    public override string ExtensionName => "CodeGuard";

    public override PropDef[] Props => s_props;

    public override MethodDef[] Methods => s_methods;

    public override bool GetProp(int index, ref TVariant value)
    {
        switch (index)
        {
            case 0:
                return Platform.SetString(ref value, typeof(CodeGuardAddIn).Assembly.GetName().Version?.ToString(3) ?? "0.0.0");
            case 1:
                return Platform.SetString(ref value, _lastError);
            case 2:
                Platform.SetBool(ref value, _cancelled);
                return true;
            case 3:
                return Platform.SetString(ref value, _fileName);
            case 4:
                if (_expires is { } expires)
                    Platform.SetDate(ref value, expires.ToDateTime(TimeOnly.MinValue));
                else
                    Platform.SetEmpty(ref value);
                return true;
            case 5:
                Platform.SetInt(ref value, _maxConnections);
                return true;
            case 6:
                return Platform.SetString(ref value, _licensedTo);
            case 7:
                return Platform.SetString(ref value, _licenseServer);
            case 8:
                return Platform.SetString(ref value, _clientId);
            case 9:
                Platform.SetBool(ref value, _leaseId != null);
                return true;
            case 10:
                return Platform.SetString(ref value, _product);
            case 11:
                return Platform.SetString(ref value, _thumbprint);
            case 12:
                return Platform.SetString(ref value, _leaseId ?? string.Empty);
            case 13:
                Platform.SetBool(ref value, _releaseOnDestroy);
                return true;
            default:
                return false;
        }
    }

    public override bool SetProp(int index, ref TVariant value)
    {
        if (index == 13)
        {
            _releaseOnDestroy = Platform.GetBool(value);
            return true;
        }

        var text = Platform.GetString(value).Trim();
        switch (index)
        {
            case 7:
                _licenseServer = text;
                return true;
            case 8:
                if (text.Length > 0)
                    _clientId = text;
                return true;
            case 10:
                _product = text;
                return true;
            case 11:
                _thumbprint = text.Replace(" ", string.Empty).ToUpperInvariant();
                return true;
            default:
                return false;
        }
    }

    // При ОсвобождатьПриУничтожении = Ложь аренда остаётся на сервере: её продлит или освободит другой объект
    public override void OnDone() => EndLease(release: _releaseOnDestroy);

    public override bool Call(int index, ref TVariant ret, Span<TVariant> args) => index switch
    {
        0 => Extract(ref ret, args),
        1 => RenewLease(ref ret),
        2 => ReleaseLease(ref ret),
        3 => AttachLease(ref ret, args),
        4 => ExtractData(ref ret, args),
        _ => Fail("Неизвестный метод"),
    };
}
