#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <atomic>
#include <cstdio>
#include <cwchar>

extern "C" {
FARPROC g_orig_GetFileVersionInfoA        = nullptr;
FARPROC g_orig_GetFileVersionInfoByHandle = nullptr;
FARPROC g_orig_GetFileVersionInfoExA      = nullptr;
FARPROC g_orig_GetFileVersionInfoExW      = nullptr;
FARPROC g_orig_GetFileVersionInfoSizeA    = nullptr;
FARPROC g_orig_GetFileVersionInfoSizeExA  = nullptr;
FARPROC g_orig_GetFileVersionInfoSizeExW  = nullptr;
FARPROC g_orig_GetFileVersionInfoSizeW    = nullptr;
FARPROC g_orig_GetFileVersionInfoW        = nullptr;
FARPROC g_orig_VerFindFileA               = nullptr;
FARPROC g_orig_VerFindFileW               = nullptr;
FARPROC g_orig_VerInstallFileA            = nullptr;
FARPROC g_orig_VerInstallFileW            = nullptr;
FARPROC g_orig_VerLanguageNameA           = nullptr;
FARPROC g_orig_VerLanguageNameW           = nullptr;
FARPROC g_orig_VerQueryValueA             = nullptr;
FARPROC g_orig_VerQueryValueW             = nullptr;
}

namespace {

constexpr size_t kPathCap = 1024;
HMODULE g_sys_version = nullptr;
std::atomic<bool> g_bootstrap_started{false};
wchar_t g_exe_dir[kPathCap]{};

DWORD WINAPI MissingExportStub() {
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

FARPROC ResolveOrStub(HMODULE mod, const char* name) {
    FARPROC p = GetProcAddress(mod, name);
    return p ? p : reinterpret_cast<FARPROC>(&MissingExportStub);
}

bool InitSystemVersion() {
    if (g_sys_version) return true;
    wchar_t sys_dir[kPathCap]{};
    const UINT len = GetSystemDirectoryW(sys_dir, static_cast<UINT>(kPathCap));
    if (len == 0 || len + 32 >= kPathCap) return false;

    wchar_t full_path[kPathCap]{};
    swprintf(full_path, kPathCap, L"%ls\\version.dll", sys_dir);
    g_sys_version = LoadLibraryW(full_path);
    if (!g_sys_version) return false;

    g_orig_GetFileVersionInfoA        = ResolveOrStub(g_sys_version, "GetFileVersionInfoA");
    g_orig_GetFileVersionInfoByHandle = ResolveOrStub(g_sys_version, "GetFileVersionInfoByHandle");
    g_orig_GetFileVersionInfoExA      = ResolveOrStub(g_sys_version, "GetFileVersionInfoExA");
    g_orig_GetFileVersionInfoExW      = ResolveOrStub(g_sys_version, "GetFileVersionInfoExW");
    g_orig_GetFileVersionInfoSizeA    = ResolveOrStub(g_sys_version, "GetFileVersionInfoSizeA");
    g_orig_GetFileVersionInfoSizeExA  = ResolveOrStub(g_sys_version, "GetFileVersionInfoSizeExA");
    g_orig_GetFileVersionInfoSizeExW  = ResolveOrStub(g_sys_version, "GetFileVersionInfoSizeExW");
    g_orig_GetFileVersionInfoSizeW    = ResolveOrStub(g_sys_version, "GetFileVersionInfoSizeW");
    g_orig_GetFileVersionInfoW        = ResolveOrStub(g_sys_version, "GetFileVersionInfoW");
    g_orig_VerFindFileA               = ResolveOrStub(g_sys_version, "VerFindFileA");
    g_orig_VerFindFileW               = ResolveOrStub(g_sys_version, "VerFindFileW");
    g_orig_VerInstallFileA            = ResolveOrStub(g_sys_version, "VerInstallFileA");
    g_orig_VerInstallFileW            = ResolveOrStub(g_sys_version, "VerInstallFileW");
    g_orig_VerLanguageNameA           = ResolveOrStub(g_sys_version, "VerLanguageNameA");
    g_orig_VerLanguageNameW           = ResolveOrStub(g_sys_version, "VerLanguageNameW");
    g_orig_VerQueryValueA             = ResolveOrStub(g_sys_version, "VerQueryValueA");
    g_orig_VerQueryValueW             = ResolveOrStub(g_sys_version, "VerQueryValueW");
    return true;
}

void EnsureDirChain(const wchar_t* path) {
    wchar_t tmp[kPathCap]{};
    size_t i = 0;
    for (; path[i] && i + 1 < kPathCap; ++i) {
        tmp[i] = path[i];
        if (tmp[i] == L'\\' || tmp[i] == L'/') {
            tmp[i + 1] = L'\0';
            if (i > 2) CreateDirectoryW(tmp, nullptr);
        }
    }
    tmp[i] = L'\0';
    if (i > 2) CreateDirectoryW(tmp, nullptr);
}

void LogLoaderLine(const char* line) {
    wchar_t local_app[kPathCap]{};
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, static_cast<DWORD>(kPathCap));
    if (n == 0 || n + 128 >= kPathCap) return;

    wchar_t log_dir[kPathCap]{};
    swprintf(log_dir, kPathCap, L"%ls\\ClausewitzX\\logs", local_app);
    EnsureDirChain(log_dir);

    wchar_t log_path[kPathCap]{};
    swprintf(log_path, kPathCap, L"%ls\\loader.log", log_dir);

    HANDLE hf = CreateFileW(log_path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[1024]{};
    const int len = std::snprintf(buf, sizeof(buf),
                                  "[%04u-%02u-%02u %02u:%02u:%02u.%03u] %s\r\n",
                                  st.wYear, st.wMonth, st.wDay,
                                  st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, line);
    if (len > 0) {
        DWORD written = 0;
        WriteFile(hf, buf, static_cast<DWORD>(len), &written, nullptr);
    }
    CloseHandle(hf);
}

bool IsTargetHoi4Process(wchar_t* out_dir, size_t out_cap) {
    wchar_t exe_path[kPathCap]{};
    const DWORD n = GetModuleFileNameW(nullptr, exe_path, static_cast<DWORD>(kPathCap));
    if (n == 0 || n >= kPathCap) return false;

    const wchar_t* slash = wcsrchr(exe_path, L'\\');
    const wchar_t* base = slash ? (slash + 1) : exe_path;
    if (_wcsicmp(base, L"hoi4.exe") != 0) return false;

    if (slash) {
        const size_t dir_len = static_cast<size_t>(slash - exe_path + 1);
        if (dir_len >= out_cap) return false;
        wmemcpy(out_dir, exe_path, dir_len);
        out_dir[dir_len] = L'\0';
    } else {
        out_dir[0] = L'\0';
    }
    return true;
}

using FnTurboCoreInit = void(__cdecl*)();

// Runs strictly OUTSIDE DllMain Loader Lock.
DWORD WINAPI DeferredCoreLoaderThread(LPVOID) {
    LogLoaderLine("version.dll proxy bootstrap thread started (outside Loader Lock).");

    const wchar_t* candidates[2] = {
        L"plugins\\clausewitzx_core.dll",
        L"clausewitzx_core.dll"
    };

    HMODULE core = nullptr;
    wchar_t loaded_path[kPathCap]{};
    for (const wchar_t* rel : candidates) {
        wchar_t full[kPathCap]{};
        swprintf(full, kPathCap, L"%ls%ls", g_exe_dir, rel);
        if (GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES) continue;
        core = LoadLibraryExW(full, nullptr,
                              LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        if (!core) {
            core = LoadLibraryW(full);
        }
        if (core) {
            wcsncpy(loaded_path, full, kPathCap - 1);
            break;
        } else {
            char msg[256]{};
            std::snprintf(msg, sizeof(msg), "LoadLibrary failed for candidate (err=%lu).",
                          static_cast<unsigned long>(GetLastError()));
            LogLoaderLine(msg);
        }
    }

    if (!core) {
        LogLoaderLine("ERROR: clausewitzx_core.dll not found or failed to load. Game continues unaccelerated.");
        return 1;
    }

    LogLoaderLine("Loaded clausewitzx_core.dll successfully.");
    auto init_fn = reinterpret_cast<FnTurboCoreInit>(GetProcAddress(core, "ClausewitzX_Initialize"));
    if (init_fn) {
        init_fn();
        LogLoaderLine("ClausewitzX_Initialize() returned.");
    } else {
        LogLoaderLine("ERROR: export ClausewitzX_Initialize missing from clausewitzx_core.dll.");
    }
    return 0;
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        HMODULE pinned = nullptr;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCWSTR>(&DllMain), &pinned);

        if (!InitSystemVersion()) {
            return FALSE;
        }

        // Never load plugins or do heavy disk/UI work under Loader Lock.
        if (IsTargetHoi4Process(g_exe_dir, kPathCap)) {
            bool expected = false;
            if (g_bootstrap_started.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
                HANDLE th = CreateThread(nullptr, 0, &DeferredCoreLoaderThread, nullptr, 0, nullptr);
                if (th) {
                    CloseHandle(th);
                }
            }
        }
    }
    return TRUE;
}
