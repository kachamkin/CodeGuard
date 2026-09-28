// Тестовый хост: эмулирует платформу 1С, загружая компоненту так же, как это делает 1cv8
// (LoadLibrary + GetClassObject + вызовы через vtable из ComponentBase.h, собранного MSVC).
// Компонента получает продукт у запущенного сервера лицензий (его поднимает test\run.ps1).
// Запуск: host.exe <CodeGuard.dll> <сервер> <server.cer> <продукт> <user.pfx> <пароль> <исходный файл> <ожидаемое имя>
//                  <stranger.pfx> <его пароль>

#define _WINDOWS
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <wincrypt.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "ComponentBase.h"
#include "AddInDefBase.h"
#include "IMemoryManager.h"

static int g_failed = 0;
static int g_passed = 0;

#define CHECK(cond, msg)                                    \
    do {                                                    \
        if (cond) { printf("  [ OK ] %s\n", msg); g_passed++; } \
        else { printf("  [FAIL] %s\n", msg); g_failed++; }  \
    } while (0)

struct MemoryManager : IMemoryManager
{
    bool ADDIN_API AllocMemory(void** pMemory, unsigned long ulCountByte) override
    {
        *pMemory = malloc(ulCountByte ? ulCountByte : 1);
        return *pMemory != nullptr;
    }
    void ADDIN_API FreeMemory(void** pMemory) override
    {
        free(*pMemory);
        *pMemory = nullptr;
    }
};

static std::string narrow(const wchar_t* text)
{
    if (!text) return "(null)";
    int len = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    std::string out(len > 0 ? len - 1 : 0, '\0');
    if (len > 1) WideCharToMultiByte(CP_UTF8, 0, text, -1, &out[0], len, nullptr, nullptr);
    return out;
}

static std::wstring widen(const char* text)
{
    int len = MultiByteToWideChar(CP_ACP, 0, text, -1, nullptr, 0);
    std::wstring out(len - 1, L'\0');
    MultiByteToWideChar(CP_ACP, 0, text, -1, &out[0], len);
    return out;
}

struct Connection : IAddInDefBase
{
    std::wstring lastError;
    int errors = 0;

    bool ADDIN_API AddError(unsigned short wcode, const WCHAR_T* source, const WCHAR_T* descr, long scode) override
    {
        errors++;
        lastError = descr ? descr : L"";
        printf("  AddError(%hu, %s): %s\n", wcode, narrow(source).c_str(), narrow(descr).c_str());
        return true;
    }
    bool ADDIN_API Read(WCHAR_T*, tVariant*, long*, WCHAR_T**) override { return false; }
    bool ADDIN_API Write(WCHAR_T*, tVariant*) override { return false; }
    bool ADDIN_API RegisterProfileAs(WCHAR_T*) override { return false; }
    bool ADDIN_API SetEventBufferDepth(long) override { return false; }
    long ADDIN_API GetEventBufferDepth() override { return 0; }
    bool ADDIN_API ExternalEvent(WCHAR_T*, WCHAR_T*, WCHAR_T*) override { return false; }
    void ADDIN_API CleanEventBuffer() override {}
    bool ADDIN_API SetStatusLine(WCHAR_T*) override { return false; }
    void ADDIN_API ResetStatusLine() override {}
};

// ---- tVariant helpers (память "платформы" = malloc/free, как в MemoryManager) ----

static void setString(tVariant& v, const std::wstring& s)
{
    tVarInit(&v);
    v.pwstrVal = (WCHAR_T*)malloc((s.size() + 1) * sizeof(WCHAR_T));
    memcpy(v.pwstrVal, s.c_str(), (s.size() + 1) * sizeof(WCHAR_T));
    v.wstrLen = (uint32_t)s.size();
    v.vt = VTYPE_PWSTR;
}

static void setBlob(tVariant& v, const std::vector<unsigned char>& data)
{
    tVarInit(&v);
    v.pstrVal = (char*)malloc(data.empty() ? 1 : data.size());
    if (!data.empty()) memcpy(v.pstrVal, data.data(), data.size());
    v.strLen = (uint32_t)data.size();
    v.vt = VTYPE_BLOB;
}

static void freeVariant(tVariant& v)
{
    if (v.vt == VTYPE_PWSTR) free(v.pwstrVal);
    else if (v.vt == VTYPE_BLOB || v.vt == VTYPE_PSTR) free(v.pstrVal);
    tVarInit(&v);
}

static std::wstring getString(const tVariant& v)
{
    if (v.vt != VTYPE_PWSTR || !v.pwstrVal) return L"";
    return std::wstring(v.pwstrVal, v.wstrLen);
}

static std::vector<unsigned char> readFile(const std::wstring& path)
{
    std::vector<unsigned char> data;
    FILE* f = _wfopen(path.c_str(), L"rb");
    if (!f) return data;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    data.resize(size > 0 ? (size_t)size : 0);
    if (size > 0) fread(data.data(), 1, data.size(), f);
    fclose(f);
    return data;
}

static std::wstring encodeBase64(const std::vector<unsigned char>& data)
{
    DWORD size = 0;
    CryptBinaryToStringW(data.data(), (DWORD)data.size(), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &size);
    std::wstring out(size, L'\0');
    CryptBinaryToStringW(data.data(), (DWORD)data.size(), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &out[0], &size);
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

static std::wstring fileNameOf(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

// Удаляет извлечённый файл и его каталог %TEMP%\CodeGuard\<id>
static void removeExtracted(const std::wstring& path)
{
    if (path.empty() || path[0] == L'<') return;
    DeleteFileW(path.c_str());
    size_t pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos) RemoveDirectoryW(path.substr(0, pos).c_str());
}

// Свойства по индексу (см. s_props в CodeGuardAddIn.cs)
enum { PROP_VERSION = 0, PROP_LAST_ERROR = 1, PROP_CANCELLED = 2, PROP_FILE_NAME = 3,
       PROP_LICENSE_EXPIRES = 4, PROP_MAX_CONNECTIONS = 5, PROP_LICENSED_TO = 6,
       PROP_LICENSE_SERVER = 7, PROP_CLIENT_ID = 8, PROP_LEASE_ACTIVE = 9, PROP_PRODUCT = 10, PROP_THUMBPRINT = 11,
       PROP_LEASE_ID = 12, PROP_RELEASE_ON_DESTROY = 13 };

static bool setPropString(IComponentBase* obj, long index, const std::wstring& value)
{
    tVariant v; setString(v, value);
    bool ok = obj->SetPropVal(index, &v);
    freeVariant(v);
    return ok;
}

// Число подкаталогов %TEMP%\CodeGuard (каждый Извлечь создаёт свой)
static int countExtractDirs()
{
    wchar_t temp[MAX_PATH];
    GetTempPathW(MAX_PATH, temp);
    std::wstring pattern = std::wstring(temp) + L"CodeGuard\\*";
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE)
        return 0;
    int count = 0;
    do
    {
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && wcscmp(data.cFileName, L".") != 0 && wcscmp(data.cFileName, L"..") != 0)
            count++;
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return count;
}

static bool setPropBool(IComponentBase* obj, long index, bool value)
{
    tVariant v; tVarInit(&v);
    v.vt = VTYPE_BOOL;
    v.bVal = value;
    return obj->SetPropVal(index, &v);
}

static std::wstring propString(IComponentBase* obj, long index)
{
    tVariant v; tVarInit(&v);
    std::wstring result = obj->GetPropVal(index, &v) ? getString(v) : L"<GetPropVal failed>";
    freeVariant(v);
    return result;
}

static bool propBool(IComponentBase* obj, long index)
{
    tVariant v; tVarInit(&v);
    bool result = obj->GetPropVal(index, &v) && v.vt == VTYPE_BOOL && v.bVal;
    freeVariant(v);
    return result;
}

// Вызов Извлечь(СертификатСервера, Ключ, Пароль); возвращает путь (пустой при ошибке)
static std::wstring extract(IComponentBase* obj, tVariant& serverCert, tVariant& key, const std::wstring& password, bool* callOk = nullptr)
{
    tVariant ret; tVarInit(&ret);
    tVariant params[3];
    params[0] = serverCert;
    params[1] = key;
    setString(params[2], password);
    bool ok = obj->CallAsFunc(0, &ret, params, 3);
    if (callOk) *callOk = ok;
    std::wstring path = ok ? getString(ret) : L"<CallAsFunc failed>";
    freeVariant(ret);
    freeVariant(params[2]);
    return path;
}

// Режим проверки диалога пароля (запускается из test\prompt.ps1, который вводит пароль за пользователя):
// Извлечь без пароля дважды — первый раз ожидается успех (после одной неверной попытки), второй — отмена.
static int promptMode(const std::wstring& dllPath, const std::wstring& server, const std::wstring& serverCerPath,
    const std::wstring& product, const std::wstring& pfxPath, const std::wstring& originalPath)
{
    std::vector<unsigned char> original = readFile(originalPath);
    HMODULE module = LoadLibraryW(dllPath.c_str());
    CHECK(module != nullptr, "LoadLibrary");
    if (!module) return 1;

    auto pGetClassObject = (GetClassObjectPtr)GetProcAddress(module, "GetClassObject");
    auto pDestroyObject = (DestroyObjectPtr)GetProcAddress(module, "DestroyObject");
    IComponentBase* obj = nullptr;
    CHECK(pGetClassObject && pDestroyObject && pGetClassObject(L"CodeGuard", &obj) != 0 && obj, "GetClassObject(CodeGuard)");
    if (!obj) return 1;

    MemoryManager memory;
    Connection connection;
    obj->setMemManager(&memory);
    obj->Init(&connection);
    setPropString(obj, PROP_LICENSE_SERVER, server);
    setPropString(obj, PROP_PRODUCT, product);

    tVariant serverArg; setString(serverArg, serverCerPath);
    tVariant pfxArg; setString(pfxArg, pfxPath);

    printf("Prompt 1: wrong password, then correct one\n");
    fflush(stdout);
    std::wstring path = extract(obj, serverArg, pfxArg, L"");
    printf("  path = %s\n  LastError = %s\n", narrow(path.c_str()).c_str(), narrow(propString(obj, PROP_LAST_ERROR).c_str()).c_str());
    CHECK(!path.empty() && path[0] != L'<' && readFile(path) == original, "prompt: extracted content equals original");
    CHECK(!propBool(obj, PROP_CANCELLED), "prompt: Cancelled == false");
    removeExtracted(path);

    printf("Prompt 2: cancel\n");
    fflush(stdout);
    path = extract(obj, serverArg, pfxArg, L"");
    printf("  path = \"%s\"\n  LastError = %s\n", narrow(path.c_str()).c_str(), narrow(propString(obj, PROP_LAST_ERROR).c_str()).c_str());
    CHECK(path.empty(), "cancel: returns \"\"");
    CHECK(propBool(obj, PROP_CANCELLED), "cancel: Cancelled == true");
    CHECK(!propString(obj, PROP_LAST_ERROR).empty(), "cancel: LastError set");

    freeVariant(pfxArg);
    freeVariant(serverArg);
    obj->Done();
    pDestroyObject(&obj);
    FreeLibrary(module);

    printf("\n%d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}

int main(int argc, char** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    if (argc == 8 && strcmp(argv[1], "--prompt") == 0)
        return promptMode(widen(argv[2]), widen(argv[3]), widen(argv[4]), widen(argv[5]), widen(argv[6]), widen(argv[7]));

    if (argc < 11)
    {
        printf("usage: host.exe <CodeGuard.dll> <server> <server.cer> <product> <user.pfx> <password> <original file> <expected name> <stranger.pfx> <stranger password>\n");
        printf("       host.exe --prompt <CodeGuard.dll> <server> <server.cer> <product> <user.pfx> <original file>\n");
        return 2;
    }

    std::wstring dllPath = widen(argv[1]);
    std::wstring server = widen(argv[2]);
    std::wstring serverCerPath = widen(argv[3]);
    std::wstring product = widen(argv[4]);
    std::wstring pfxPath = widen(argv[5]);
    std::wstring password = widen(argv[6]);
    std::wstring originalPath = widen(argv[7]);
    std::wstring expectedName = widen(argv[8]);
    std::wstring strangerPath = widen(argv[9]);
    std::wstring strangerPassword = widen(argv[10]);

    std::vector<unsigned char> original = readFile(originalPath);
    std::vector<unsigned char> pfxBytes = readFile(pfxPath);
    std::vector<unsigned char> serverCerBytes = readFile(serverCerPath);
    CHECK(!original.empty() && !pfxBytes.empty() && !serverCerBytes.empty(), "test inputs readable");

    printf("Loading %s\n", argv[1]);
    HMODULE module = LoadLibraryW(dllPath.c_str());
    CHECK(module != nullptr, "LoadLibrary");
    if (!module) { printf("  error %lu\n", GetLastError()); return 1; }

    auto pGetClassNames = (GetClassNamesPtr)GetProcAddress(module, "GetClassNames");
    auto pGetClassObject = (GetClassObjectPtr)GetProcAddress(module, "GetClassObject");
    auto pDestroyObject = (DestroyObjectPtr)GetProcAddress(module, "DestroyObject");
    auto pSetPlatformCapabilities = (SetPlatformCapabilitiesPtr)GetProcAddress(module, "SetPlatformCapabilities");
    CHECK(pGetClassNames && pGetClassObject && pDestroyObject && pSetPlatformCapabilities, "exports GetClassNames/GetClassObject/DestroyObject/SetPlatformCapabilities");
    if (!pGetClassNames || !pGetClassObject || !pDestroyObject) return 1;

    const WCHAR_T* classNames = pGetClassNames();
    printf("  GetClassNames = %s\n", narrow(classNames).c_str());
    CHECK(classNames && wcscmp(classNames, L"CodeGuard") == 0, "GetClassNames == CodeGuard");
    if (pSetPlatformCapabilities)
        CHECK(pSetPlatformCapabilities(eAppCapabilities1) == eAppCapabilitiesLast, "SetPlatformCapabilities");

    IComponentBase* obj = nullptr;
    CHECK(pGetClassObject(L"NoSuchClass", &obj) == 0 && obj == nullptr, "GetClassObject(unknown) == 0");
    long long created = pGetClassObject(L"CodeGuard", &obj);
    CHECK(created != 0 && obj != nullptr, "GetClassObject(CodeGuard)");
    if (!obj) return 1;

    MemoryManager memory;
    Connection connection;
    CHECK(obj->setMemManager(&memory), "setMemManager");
    CHECK(obj->Init(&connection), "Init");
    CHECK(obj->GetInfo() == 2000, "GetInfo == 2000");

    WCHAR_T* extension = nullptr;
    CHECK(obj->RegisterExtensionAs(&extension) && extension && wcscmp(extension, L"CodeGuard") == 0, "RegisterExtensionAs == CodeGuard");
    free(extension);

    // --- метаданные
    printf("Metadata\n");
    CHECK(obj->GetNProps() == 14, "GetNProps == 14");
    CHECK(obj->GetNMethods() == 5, "GetNMethods == 5");
    CHECK(obj->FindMethod(L"Extract") == 0 && obj->FindMethod(L"Извлечь") == 0 && obj->FindMethod(L"извлечь") == 0, "FindMethod Extract / Извлечь (case-insensitive)");
    CHECK(obj->FindMethod(L"RenewLease") == 1 && obj->FindMethod(L"ПродлитьЛицензию") == 1, "FindMethod RenewLease / ПродлитьЛицензию");
    CHECK(obj->FindMethod(L"ReleaseLease") == 2 && obj->FindMethod(L"ОсвободитьЛицензию") == 2, "FindMethod ReleaseLease / ОсвободитьЛицензию");
    CHECK(obj->FindMethod(L"AttachLease") == 3 && obj->FindMethod(L"ПодхватитьАренду") == 3, "FindMethod AttachLease / ПодхватитьАренду");
    CHECK(obj->FindMethod(L"ExtractData") == 4 && obj->FindMethod(L"ИзвлечьДанные") == 4, "FindMethod ExtractData / ИзвлечьДанные");
    CHECK(obj->FindMethod(L"Nope") == -1, "FindMethod unknown == -1");
    CHECK(obj->FindProp(L"Version") == PROP_VERSION && obj->FindProp(L"Версия") == PROP_VERSION, "FindProp Version / Версия");
    CHECK(obj->FindProp(L"LastError") == PROP_LAST_ERROR && obj->FindProp(L"ПоследняяОшибка") == PROP_LAST_ERROR, "FindProp LastError / ПоследняяОшибка");
    CHECK(obj->FindProp(L"Cancelled") == PROP_CANCELLED && obj->FindProp(L"Отменено") == PROP_CANCELLED, "FindProp Cancelled / Отменено");
    CHECK(obj->FindProp(L"FileName") == PROP_FILE_NAME && obj->FindProp(L"ИмяФайла") == PROP_FILE_NAME, "FindProp FileName / ИмяФайла");
    CHECK(obj->FindProp(L"LicenseExpires") == PROP_LICENSE_EXPIRES && obj->FindProp(L"ЛицензияДействуетДо") == PROP_LICENSE_EXPIRES, "FindProp LicenseExpires / ЛицензияДействуетДо");
    CHECK(obj->FindProp(L"MaxConnections") == PROP_MAX_CONNECTIONS && obj->FindProp(L"МаксимумПодключений") == PROP_MAX_CONNECTIONS, "FindProp MaxConnections / МаксимумПодключений");
    CHECK(obj->FindProp(L"LicensedTo") == PROP_LICENSED_TO && obj->FindProp(L"ЛицензияВыдана") == PROP_LICENSED_TO, "FindProp LicensedTo / ЛицензияВыдана");
    CHECK(obj->FindProp(L"Product") == PROP_PRODUCT && obj->FindProp(L"Продукт") == PROP_PRODUCT, "FindProp Product / Продукт");
    CHECK(obj->FindProp(L"Thumbprint") == PROP_THUMBPRINT && obj->FindProp(L"ОтпечатокСертификата") == PROP_THUMBPRINT, "FindProp Thumbprint / ОтпечатокСертификата");
    CHECK(obj->FindProp(L"LeaseId") == PROP_LEASE_ID && obj->FindProp(L"ИдентификаторАренды") == PROP_LEASE_ID, "FindProp LeaseId / ИдентификаторАренды");
    CHECK(obj->FindProp(L"ReleaseOnDestroy") == PROP_RELEASE_ON_DESTROY && obj->FindProp(L"ОсвобождатьПриУничтожении") == PROP_RELEASE_ON_DESTROY,
          "FindProp ReleaseOnDestroy / ОсвобождатьПриУничтожении");
    for (long i = 0; i < obj->GetNMethods(); i++)
    {
        const WCHAR_T* en = obj->GetMethodName(i, 0);
        const WCHAR_T* ru = obj->GetMethodName(i, 1);
        printf("  method %ld: %s / %s, params=%ld, retval=%d\n", i, narrow(en).c_str(), narrow(ru).c_str(), obj->GetNParams(i), (int)obj->HasRetVal(i));
        free((void*)en); free((void*)ru);
    }
    for (long i = 0; i < obj->GetNProps(); i++)
    {
        const WCHAR_T* en = obj->GetPropName(i, 0);
        const WCHAR_T* ru = obj->GetPropName(i, 1);
        printf("  prop %ld: %s / %s, readable=%d, writable=%d\n", i, narrow(en).c_str(), narrow(ru).c_str(), (int)obj->IsPropReadable(i), (int)obj->IsPropWritable(i));
        free((void*)en); free((void*)ru);
    }
    CHECK(obj->GetNParams(0) == 3 && obj->HasRetVal(0), "Extract: 3 params, has return value");
    CHECK(!obj->IsPropWritable(0) && !obj->IsPropWritable(1) && !obj->IsPropWritable(2) && !obj->IsPropWritable(3) &&
          !obj->IsPropWritable(4) && !obj->IsPropWritable(5) && !obj->IsPropWritable(6) && !obj->IsPropWritable(9) &&
          !obj->IsPropWritable(PROP_LEASE_ID),
          "read-only props: all except LicenseServer/ClientId/Product/Thumbprint/ReleaseOnDestroy");
    CHECK(obj->IsPropWritable(PROP_LICENSE_SERVER) && obj->IsPropWritable(PROP_CLIENT_ID) &&
          obj->IsPropWritable(PROP_PRODUCT) && obj->IsPropWritable(PROP_THUMBPRINT) && obj->IsPropWritable(PROP_RELEASE_ON_DESTROY),
          "LicenseServer / ClientId / Product / Thumbprint / ReleaseOnDestroy writable");

    tVariant def; tVarInit(&def);
    CHECK(!obj->GetParamDefValue(0, 0, &def), "Extract/ServerCertificate is required (no default)");
    freeVariant(def);
    CHECK(obj->GetParamDefValue(0, 1, &def) && def.vt == VTYPE_PWSTR && def.wstrLen == 0, "GetParamDefValue Extract/Key == \"\" (optional)");
    freeVariant(def);
    CHECK(obj->GetParamDefValue(0, 2, &def) && def.vt == VTYPE_PWSTR && def.wstrLen == 0, "GetParamDefValue Extract/Password == \"\"");
    freeVariant(def);

    std::wstring version = propString(obj, PROP_VERSION);
    printf("  Version = %s\n", narrow(version.c_str()).c_str());
    CHECK(!version.empty(), "GetPropVal Version");
    CHECK(propString(obj, PROP_FILE_NAME).empty(), "FileName empty before Extract");
    CHECK(propString(obj, PROP_LAST_ERROR).empty() && !propBool(obj, PROP_CANCELLED), "LastError empty, Cancelled false initially");

    tVariant serverArg; setString(serverArg, serverCerPath);
    tVariant pfxArg;
    bool callOk = false;

    // --- Без СерверЛицензий / Продукт — понятная ошибка, без обращения к сети
    printf("Extract without LicenseServer / Product\n");
    setString(pfxArg, pfxPath);
    std::wstring bad = extract(obj, serverArg, pfxArg, password, &callOk);
    CHECK(callOk && bad.empty() && propString(obj, PROP_LAST_ERROR).find(L"СерверЛицензий") != std::wstring::npos, "no server: LastError names СерверЛицензий");
    CHECK(setPropString(obj, PROP_LICENSE_SERVER, server) && propString(obj, PROP_LICENSE_SERVER) == server, "set LicenseServer");
    bad = extract(obj, serverArg, pfxArg, password, &callOk);
    CHECK(callOk && bad.empty() && propString(obj, PROP_LAST_ERROR).find(L"Продукт") != std::wstring::npos, "no product: LastError names Продукт");
    CHECK(setPropString(obj, PROP_PRODUCT, product) && propString(obj, PROP_PRODUCT) == product, "set Product");
    freeVariant(pfxArg);

    // --- Сервер: путь к .cer; ключ: путь к PFX
    printf("Extract(server.cer path, pfx path, password)\n");
    setString(pfxArg, pfxPath);
    std::wstring path1 = extract(obj, serverArg, pfxArg, password);
    freeVariant(pfxArg);
    printf("  path = %s\n  LastError = %s\n", narrow(path1.c_str()).c_str(), narrow(propString(obj, PROP_LAST_ERROR).c_str()).c_str());
    CHECK(!path1.empty() && path1[0] != L'<', "returns non-empty path");
    CHECK(fileNameOf(path1) == expectedName, "received file keeps the packed name");
    CHECK(readFile(path1) == original, "received content equals original (binary exact)");
    CHECK(propString(obj, PROP_FILE_NAME) == expectedName, "FileName == packed name");
    CHECK(propBool(obj, PROP_LEASE_ACTIVE), "LeaseActive == true");
    CHECK(!propString(obj, PROP_LEASE_ID).empty(), "LeaseId set after Extract");
    std::wstring thumbprint = propString(obj, PROP_THUMBPRINT);
    printf("  Thumbprint = %s\n", narrow(thumbprint.c_str()).c_str());
    CHECK(thumbprint.size() == 40, "Thumbprint of the installed client certificate");
    CHECK(propString(obj, PROP_LAST_ERROR).empty() && !propBool(obj, PROP_CANCELLED), "LastError empty, Cancelled false after success");

    // --- Сервер: ДвоичныеДанные; ключ: ДвоичныеДанные
    printf("Extract(server.cer blob, pfx blob, password)\n");
    tVariant serverBlob; setBlob(serverBlob, serverCerBytes);
    setBlob(pfxArg, pfxBytes);
    std::wstring path2 = extract(obj, serverBlob, pfxArg, password);
    freeVariant(pfxArg);
    freeVariant(serverBlob);
    CHECK(!path2.empty() && path2[0] != L'<' && readFile(path2) == original, "blob: received content equals original");
    CHECK(path2 != path1, "each call writes to its own temp directory");

    // --- Ключ: Base64
    printf("Extract(server.cer path, pfx base64, password)\n");
    setString(pfxArg, encodeBase64(pfxBytes));
    std::wstring path3 = extract(obj, serverArg, pfxArg, password);
    freeVariant(pfxArg);
    CHECK(!path3.empty() && path3[0] != L'<' && readFile(path3) == original, "base64: received content equals original");

    // --- Ключ не передан: берётся ОтпечатокСертификата (сертификат установлен первым вызовом)
    printf("Extract(server.cer path) by thumbprint\n");
    setString(pfxArg, L"");
    std::wstring path4 = extract(obj, serverArg, pfxArg, L"");
    freeVariant(pfxArg);
    printf("  LastError = %s\n", narrow(propString(obj, PROP_LAST_ERROR).c_str()).c_str());
    CHECK(!path4.empty() && path4[0] != L'<' && readFile(path4) == original, "thumbprint: received content equals original");

    // --- Неверный пароль
    printf("Extract(pfx path, wrong password)\n");
    setString(pfxArg, pfxPath);
    bad = extract(obj, serverArg, pfxArg, L"definitely-wrong", &callOk);
    freeVariant(pfxArg);
    std::wstring lastError = propString(obj, PROP_LAST_ERROR);
    printf("  LastError = %s\n", narrow(lastError.c_str()).c_str());
    CHECK(callOk && bad.empty(), "wrong password: returns \"\" without platform error");
    CHECK(!lastError.empty(), "wrong password: LastError set");
    CHECK(!propBool(obj, PROP_CANCELLED), "wrong password: Cancelled == false");

    // --- Клиент без лицензии (правильный пароль, но KeyId нет в licenses.json)
    printf("Extract(stranger pfx, its password)\n");
    setString(pfxArg, strangerPath);
    bad = extract(obj, serverArg, pfxArg, strangerPassword, &callOk);
    freeVariant(pfxArg);
    lastError = propString(obj, PROP_LAST_ERROR);
    printf("  LastError = %s\n", narrow(lastError.c_str()).c_str());
    CHECK(callOk && bad.empty(), "stranger: returns \"\"");
    CHECK(lastError.find(L"Нет лицензии") != std::wstring::npos, "stranger: server denies (no license)");
    CHECK(!propBool(obj, PROP_LEASE_ACTIVE), "stranger: LeaseActive == false");

    // --- Чужой сертификат сервера: пиннинг не пускает
    printf("Extract(wrong server certificate)\n");
    std::wstring userCerPath = pfxPath.substr(0, pfxPath.size() - 4) + L".cer";
    tVariant wrongServer; setString(wrongServer, userCerPath);
    setString(pfxArg, pfxPath);
    bad = extract(obj, wrongServer, pfxArg, password, &callOk);
    freeVariant(pfxArg);
    freeVariant(wrongServer);
    lastError = propString(obj, PROP_LAST_ERROR);
    printf("  LastError = %s\n", narrow(lastError.c_str()).c_str());
    CHECK(callOk && bad.empty() && lastError.find(L"TLS") != std::wstring::npos, "wrong server certificate: TLS rejected");

    // --- Не файл, не Base64 и не отпечаток
    printf("Extract(garbage)\n");
    setString(pfxArg, L"C:\\no\\such\\file.pfx");
    bad = extract(obj, serverArg, pfxArg, password, &callOk);
    freeVariant(pfxArg);
    printf("  LastError = %s\n", narrow(propString(obj, PROP_LAST_ERROR).c_str()).c_str());
    CHECK(callOk && bad.empty() && !propString(obj, PROP_LAST_ERROR).empty(), "garbage: returns \"\" with LastError");

    // --- Успех после ошибки сбрасывает LastError
    setString(pfxArg, pfxPath);
    std::wstring path5 = extract(obj, serverArg, pfxArg, password);
    freeVariant(pfxArg);
    CHECK(!path5.empty() && path5[0] != L'<' && propString(obj, PROP_LAST_ERROR).empty(), "success after failure clears LastError");

    // --- Аренда переживает объект (серверный вызов 1С): ОсвобождатьПриУничтожении = Ложь, следующий объект
    //     подхватывает её по ИдентификаторАренды, продлевает и освобождает
    printf("Lease survives its object (ReleaseOnDestroy = false + AttachLease)\n");
    auto create = [&]() -> IComponentBase* {
        IComponentBase* o = nullptr;
        if (pGetClassObject(L"CodeGuard", &o) == 0 || !o) return nullptr;
        o->setMemManager(&memory);
        o->Init(&connection);
        setPropString(o, PROP_LICENSE_SERVER, server);
        setPropString(o, PROP_PRODUCT, product);
        setPropString(o, PROP_THUMBPRINT, thumbprint);
        return o;
    };
    auto destroy = [&](IComponentBase*& o) { o->Done(); pDestroyObject(&o); };
    auto callBool = [](IComponentBase* o, long method, tVariant* params, long count) -> bool {
        tVariant r; tVarInit(&r);
        bool result = o->CallAsFunc(method, &r, params, count) && r.vt == VTYPE_BOOL && r.bVal;
        freeVariant(r);
        return result;
    };
    auto attach = [&](IComponentBase* o, const std::wstring& id) -> bool {
        tVariant args[2]; setString(args[0], id); setString(args[1], serverCerPath);
        bool result = callBool(o, 3, args, 2);
        freeVariant(args[0]); freeVariant(args[1]);
        return result;
    };
    CHECK(propBool(obj, PROP_RELEASE_ON_DESTROY), "ReleaseOnDestroy == true by default");

    IComponentBase* first = create();
    tVariant noKey; setString(noKey, L"");
    std::wstring path6 = first ? extract(first, serverArg, noKey, L"") : L"";
    freeVariant(noKey);
    std::wstring leaseId = first ? propString(first, PROP_LEASE_ID) : L"";
    CHECK(!path6.empty() && path6[0] != L'<' && !leaseId.empty(), "Extract by thumbprint gives a LeaseId");
    if (first)
    {
        CHECK(setPropBool(first, PROP_RELEASE_ON_DESTROY, false) && !propBool(first, PROP_RELEASE_ON_DESTROY), "set ReleaseOnDestroy = false");
        destroy(first);
    }
    if (!path6.empty() && path6[0] != L'<') removeExtracted(path6);

    IComponentBase* second = create();
    if (second)
    {
        CHECK(attach(second, leaseId) && propBool(second, PROP_LEASE_ACTIVE) && propString(second, PROP_LEASE_ID) == leaseId,
              "AttachLease picks up the lease by id");
        CHECK(callBool(second, 1, nullptr, 0), "lease survived destruction of its object: RenewLease == true");
        CHECK(callBool(second, 2, nullptr, 0) && !propBool(second, PROP_LEASE_ACTIVE), "ReleaseLease through the attached object");
        destroy(second);
    }

    IComponentBase* third = create();
    if (third)
    {
        attach(third, leaseId);
        bool renewed = callBool(third, 1, nullptr, 0);
        printf("  LastError = %s\n", narrow(propString(third, PROP_LAST_ERROR).c_str()).c_str());
        CHECK(!renewed && !propBool(third, PROP_LEASE_ACTIVE) && propString(third, PROP_LAST_ERROR).find(L"отказал") != std::wstring::npos,
              "released lease: RenewLease == false with the server's reason");
        setPropString(third, PROP_THUMBPRINT, L"");
        CHECK(!attach(third, leaseId) && propString(third, PROP_LAST_ERROR).find(L"ОтпечатокСертификата") != std::wstring::npos,
              "AttachLease without Thumbprint: false, LastError names ОтпечатокСертификата");
        destroy(third);
    }

    // --- ИзвлечьДанные: продукт как ДвоичныеДанные, без файла во временном каталоге
    printf("ExtractData(server.cer path, pfx path, password)\n");
    {
        int dirsBefore = countExtractDirs();
        tVariant r; tVarInit(&r);
        tVariant params[3];
        params[0] = serverArg; // не освобождается здесь — это serverArg
        setString(params[1], pfxPath);
        setString(params[2], password);
        bool ok = obj->CallAsFunc(4, &r, params, 3);
        bool same = ok && r.vt == VTYPE_BLOB && r.strLen == original.size() &&
                    memcmp(r.pstrVal, original.data(), original.size()) == 0;
        freeVariant(r);
        CHECK(same, "ExtractData returns the content as binary data (exact)");
        CHECK(countExtractDirs() == dirsBefore, "ExtractData writes nothing to %TEMP%\\CodeGuard");
        CHECK(propString(obj, PROP_FILE_NAME) == expectedName && propBool(obj, PROP_LEASE_ACTIVE), "ExtractData: FileName and lease as with Extract");

        freeVariant(params[1]);
        setString(params[1], L"not-a-key");
        tVarInit(&r);
        ok = obj->CallAsFunc(4, &r, params, 3);
        CHECK(ok && r.vt == VTYPE_EMPTY && !propString(obj, PROP_LAST_ERROR).empty(), "ExtractData error: Undefined with LastError");
        freeVariant(r);
        freeVariant(params[1]);
        freeVariant(params[2]);
    }

    // --- ОсвободитьЛицензию
    tVariant ret; tVarInit(&ret);
    CHECK(obj->CallAsFunc(2, &ret, nullptr, 0) && !propBool(obj, PROP_LEASE_ACTIVE), "ReleaseLease clears LeaseActive");
    freeVariant(ret);
    freeVariant(serverArg);

    for (const auto& extractedPath : { path1, path2, path3, path4, path5 })
        removeExtracted(extractedPath);

    // --- Без параметров: платформе возвращается false + AddError
    printf("Extract() without params\n");
    int errorsBefore = connection.errors;
    CHECK(!obj->CallAsFunc(0, &ret, nullptr, 0), "CallAsFunc with 0 params returns false");
    CHECK(connection.errors == errorsBefore + 1, "AddError was called");

    // --- второй объект живёт независимо
    printf("Second instance\n");
    IComponentBase* obj2 = nullptr;
    CHECK(pGetClassObject(L"CodeGuard", &obj2) != 0 && obj2 && obj2 != obj, "GetClassObject second instance");
    if (obj2)
    {
        obj2->setMemManager(&memory);
        obj2->Init(&connection);
        CHECK(propString(obj2, PROP_LAST_ERROR).empty(), "second instance has its own LastError (empty)");
        obj2->Done();
        CHECK(pDestroyObject(&obj2) == 0 && obj2 == nullptr, "DestroyObject second instance");
    }

    obj->Done();
    CHECK(pDestroyObject(&obj) == 0 && obj == nullptr, "DestroyObject");
    IComponentBase* nothing = nullptr;
    CHECK(pDestroyObject(&nothing) == -1, "DestroyObject(null) == -1");

    FreeLibrary(module);

    printf("\n%d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
