// Действия интерфейса инсталлятора CodeGuard (DLL в таблице Binary MSI).
//
//   BrowseFile — стандартное окно «Открыть» для кнопок «Обзор…». Параметры берутся из свойств:
//     CG_BROWSE_PROPERTY  имя свойства, в которое записать выбранный путь (например, CG_PFX)
//     CG_BROWSE_FILTER    фильтр вида "Описание|*.pfx;*.p12|Все файлы|*.*"
//     CG_BROWSE_TITLE     заголовок окна
//   Начальная папка — папка текущего значения свойства. Отмена оставляет свойство как было.
//
//   CheckTpm — CG_TPM = "1", если доступен TPM (открывается Microsoft Platform Crypto Provider).
//     Ключ сервера лицензий создаётся в TPM; без него установка запрещена условием запуска.
//
// Собирается cl.exe из проекта инсталлятора (цель BuildActions), CRT статический (/MT) —
// на целевой машине не нужен VC++ Redistributable.

#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <commdlg.h>
#include <ncrypt.h>
#include <string>
#include <vector>

namespace
{
    std::wstring GetProperty(MSIHANDLE install, const wchar_t* name)
    {
        wchar_t probe[1] = L"";
        DWORD length = 0;
        const UINT result = MsiGetPropertyW(install, name, probe, &length);
        if (result != ERROR_MORE_DATA && result != ERROR_SUCCESS)
            return std::wstring();

        std::vector<wchar_t> buffer(static_cast<size_t>(length) + 1);
        length = static_cast<DWORD>(buffer.size());
        if (MsiGetPropertyW(install, name, buffer.data(), &length) != ERROR_SUCCESS)
            return std::wstring();
        return std::wstring(buffer.data(), length);
    }

    // Папка из пути к файлу (или сам путь, если это существующая папка); пусто — не удалось
    std::wstring DirectoryOf(const std::wstring& path)
    {
        if (path.empty())
            return std::wstring();

        const DWORD attributes = GetFileAttributesW(path.c_str());
        if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY))
            return path;

        const size_t slash = path.find_last_of(L"\\/");
        if (slash == std::wstring::npos)
            return std::wstring();

        std::wstring directory = path.substr(0, slash);
        const DWORD dirAttributes = GetFileAttributesW(directory.c_str());
        return dirAttributes != INVALID_FILE_ATTRIBUTES && (dirAttributes & FILE_ATTRIBUTE_DIRECTORY) ? directory : std::wstring();
    }

    struct BrowseRequest
    {
        HWND owner = nullptr;
        std::wstring filter;       // уже с нулями вместо '|' и двойным нулём в конце
        std::wstring title;
        std::wstring initialDir;
        std::wstring selected;     // результат
        bool ok = false;
    };

    // Окно «Открыть» показывается в отдельном STA-потоке: поток действия MSI может быть не инициализирован для COM
    DWORD WINAPI BrowseThread(LPVOID parameter)
    {
        auto* request = static_cast<BrowseRequest*>(parameter);
        const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

        std::vector<wchar_t> file(32768, L'\0');
        OPENFILENAMEW ofn = {};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = request->owner;
        ofn.lpstrFilter = request->filter.c_str();
        ofn.nFilterIndex = 1;
        ofn.lpstrFile = file.data();
        ofn.nMaxFile = static_cast<DWORD>(file.size());
        ofn.lpstrInitialDir = request->initialDir.empty() ? nullptr : request->initialDir.c_str();
        ofn.lpstrTitle = request->title.empty() ? nullptr : request->title.c_str();
        ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;

        if (GetOpenFileNameW(&ofn))
        {
            request->selected = file.data();
            request->ok = true;
        }

        if (SUCCEEDED(com))
            CoUninitialize();
        return 0;
    }
}

extern "C" __declspec(dllexport) UINT __stdcall CheckTpm(MSIHANDLE install)
{
    NCRYPT_PROV_HANDLE provider = 0;
    const SECURITY_STATUS status = NCryptOpenStorageProvider(&provider, MS_PLATFORM_CRYPTO_PROVIDER, 0);
    if (status == ERROR_SUCCESS)
    {
        NCryptFreeObject(provider);
        MsiSetPropertyW(install, L"CG_TPM", L"1");
    }
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall BrowseFile(MSIHANDLE install)
{
    const std::wstring target = GetProperty(install, L"CG_BROWSE_PROPERTY");
    if (target.empty())
        return ERROR_SUCCESS;

    BrowseRequest request;
    request.owner = GetForegroundWindow(); // окно мастера MSI, на котором нажали «Обзор…»
    request.title = GetProperty(install, L"CG_BROWSE_TITLE");
    request.initialDir = DirectoryOf(GetProperty(install, target.c_str()));

    std::wstring filter = GetProperty(install, L"CG_BROWSE_FILTER");
    if (filter.empty())
        filter = L"Все файлы (*.*)|*.*";
    for (auto& ch : filter)
        if (ch == L'|')
            ch = L'\0';
    filter.push_back(L'\0');
    filter.push_back(L'\0');
    request.filter = filter;

    HANDLE thread = CreateThread(nullptr, 0, BrowseThread, &request, 0, nullptr);
    if (thread == nullptr)
        return ERROR_SUCCESS;
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);

    if (request.ok)
        MsiSetPropertyW(install, target.c_str(), request.selected.c_str());
    return ERROR_SUCCESS; // отмена и ошибки не прерывают установку
}
