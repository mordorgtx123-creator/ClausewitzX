#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include "storage.h"
#include <new>
#include <atomic>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <vector>
#include <mutex>

namespace turbo::storage {

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
namespace {
std::mutex g_root_mu;
std::wstring g_root_override;

bool CreateDirRecursive(const std::wstring& path) {
    if (path.empty()) return false;
    std::wstring tmp;
    tmp.reserve(path.size());
    for (size_t i = 0; i < path.size(); ++i) {
        const wchar_t ch = path[i];
        tmp.push_back(ch);
        if ((ch == L'\\' || ch == L'/') && i > 2) {
            CreateDirectoryW(tmp.c_str(), nullptr);
        }
    }
    if (CreateDirectoryW(path.c_str(), nullptr)) return true;
    const DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS) {
        const DWORD attr = GetFileAttributesW(path.c_str());
        return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    return false;
}

std::wstring Join(const std::wstring& a, const wchar_t* b) {
    if (a.empty()) return b;
    if (a.back() == L'\\' || a.back() == L'/') return a + b;
    return a + L"\\" + b;
}

} // namespace

void SetRootOverrideForTests(const std::wstring& root_dir) {
    std::lock_guard<std::mutex> lk(g_root_mu);
    g_root_override = root_dir;
}

void ClearRootOverrideForTests() {
    std::lock_guard<std::mutex> lk(g_root_mu);
    g_root_override.clear();
}

std::wstring GetRootDir() {
    {
        std::lock_guard<std::mutex> lk(g_root_mu);
        if (!g_root_override.empty()) return g_root_override;
    }
    wchar_t buf[1024]{};
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, 1024);
    if (n > 0 && n < 900) {
        return Join(buf, L"ClausewitzX");
    }
    const DWORD tn = GetTempPathW(1024, buf);
    if (tn > 0 && tn < 900) {
        return Join(buf, L"ClausewitzX");
    }
    return L"ClausewitzX";
}

std::wstring GetLogsDir()  { return Join(GetRootDir(), L"logs"); }
std::wstring GetCacheDir() { return Join(GetRootDir(), L"cache"); }
std::wstring GetBenchDir() { return Join(GetRootDir(), L"bench"); }
std::wstring GetDumpsDir() { return Join(GetRootDir(), L"dumps"); }

std::wstring GetConfigPath()     { return Join(GetRootDir(), L"config.json"); }
std::wstring GetCrashGuardPath() { return Join(GetRootDir(), L"crash_guard.json"); }
std::wstring GetSigCachePath()   { return Join(GetCacheDir(), L"sig_cache.bin"); }
std::wstring GetHwProfilePath()  { return Join(GetCacheDir(), L"hw_profile.json"); }
std::wstring GetCoreLogPath()    { return Join(GetLogsDir(), L"clausewitzx.log"); }

bool EnsureDirectories() {
    bool ok = CreateDirRecursive(GetRootDir());
    ok = CreateDirRecursive(GetLogsDir()) && ok;
    ok = CreateDirRecursive(GetCacheDir()) && ok;
    ok = CreateDirRecursive(GetBenchDir()) && ok;
    ok = CreateDirRecursive(GetDumpsDir()) && ok;
    return ok;
}

bool WriteFileAtomicW(const std::wstring& target_path, const void* data, size_t size) {
    if(target_path.empty() || target_path.find(L'\0')!=std::wstring::npos || (size&&!data))return false;
    // Resolve a relative destination once, before opening anything, so the
    // same directory is used for creation and handle-based publication.
    const DWORD needed=GetFullPathNameW(target_path.c_str(),0,nullptr,nullptr);
    if(!needed||needed>32768)return false;
    std::wstring target(needed,L'\0');
    const DWORD length=GetFullPathNameW(target_path.c_str(),needed,target.data(),nullptr);
    if(!length||length>=needed)return false;
    target.resize(length);
    const size_t slash = target.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        CreateDirRecursive(target.substr(0, slash));
    }

    // A previous crashed run (or an unrelated file) may already own a
    // candidate staging name. Never truncate or clean up that file.
    static std::atomic<uint64_t> next_temp{0};
    const size_t name_bytes=target.size()*sizeof(wchar_t);
    const size_t rename_bytes=std::max(sizeof(FILE_RENAME_INFO),
        offsetof(FILE_RENAME_INFO,FileName)+name_bytes+sizeof(wchar_t));
    std::vector<std::uintptr_t> rename_buf((rename_bytes+sizeof(std::uintptr_t)-1)/sizeof(std::uintptr_t));
    auto* rename=reinterpret_cast<FILE_RENAME_INFO*>(rename_buf.data());
    rename->ReplaceIfExists=TRUE;
    rename->RootDirectory=nullptr;
    rename->FileNameLength=static_cast<DWORD>(name_bytes);
    std::memcpy(rename->FileName,target.c_str(),name_bytes+sizeof(wchar_t));
    const std::wstring prefix=target+L".tmp."+std::to_wstring(GetCurrentProcessId())+L".";
    std::wstring tmp_path;
    HANDLE hf=INVALID_HANDLE_VALUE;
    for(unsigned attempt=0;attempt<32 && hf==INVALID_HANDLE_VALUE;++attempt){
        tmp_path=prefix+std::to_wstring(next_temp.fetch_add(1,std::memory_order_relaxed));
        hf=CreateFileW(tmp_path.c_str(),GENERIC_WRITE|DELETE,0,nullptr,CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(hf==INVALID_HANDLE_VALUE){
            const auto err=GetLastError();
            if(err!=ERROR_FILE_EXISTS && err!=ERROR_ALREADY_EXISTS)return false;
        }
    }
    if(hf==INVALID_HANDLE_VALUE)return false;

    const auto* ptr = static_cast<const uint8_t*>(data);
    size_t rem = size;
    bool ok = true;
    while (rem > 0) {
        const DWORD chunk = static_cast<DWORD>(rem > (1u << 24) ? (1u << 24) : rem);
        DWORD written = 0;
        if (!WriteFile(hf, ptr, chunk, &written, nullptr) || written != chunk) {
            ok = false;
            break;
        }
        ptr += chunk;
        rem -= chunk;
    }
    if(ok)ok=FlushFileBuffers(hf)!=FALSE;
    if(ok)ok=SetFileInformationByHandle(hf,FileRenameInfo,rename,static_cast<DWORD>(rename_bytes))!=FALSE;
    if(!ok){
        // Delete only the handle that this call exclusively created, never a
        // new occupant of a recycled staging pathname after close.
        FILE_DISPOSITION_INFO discard{TRUE};
        (void)SetFileInformationByHandle(hf,FileDispositionInfo,&discard,sizeof(discard));
    }
    const BOOL closed=CloseHandle(hf);
    return ok&&closed!=FALSE;
}

bool WriteTextAtomicW(const std::wstring& target_path, const std::string& utf8_text) {
    return WriteFileAtomicW(target_path, utf8_text.data(), utf8_text.size());
}

#endif // native tests never resolve live/user directories

bool DefinitelyMissingW(const std::wstring& path) noexcept {
    const auto attrs=GetFileAttributesW(path.c_str());
    const auto error=attrs==INVALID_FILE_ATTRIBUTES?GetLastError():ERROR_SUCCESS;
    return DefinitelyMissingWinError(attrs!=INVALID_FILE_ATTRIBUTES,error);
}

bool ReadFileBytesW(const std::wstring& path, std::string& out_bytes) {
    out_bytes.clear();
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    struct CloseOnExit {HANDLE h;~CloseOnExit(){CloseHandle(h);}} owner{hf};

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart < 0 || sz.QuadPart > (64LL * 1024 * 1024)) {
        return false;
    }
    try{out_bytes.resize(static_cast<size_t>(sz.QuadPart));}catch(const std::bad_alloc&){out_bytes.clear();return false;}
    size_t pos = 0;
    while (pos < out_bytes.size()) {
        const size_t rem = out_bytes.size() - pos;
        const DWORD chunk = static_cast<DWORD>(rem > (1u << 24) ? (1u << 24) : rem);
        DWORD nread = 0;
        if (!ReadFile(hf, out_bytes.data() + pos, chunk, &nread, nullptr) || nread == 0) {
            out_bytes.clear();
            return false;
        }
        pos += nread;
    }
    LARGE_INTEGER final_size{};
    if(!GetFileSizeEx(hf,&final_size)||final_size.QuadPart!=sz.QuadPart){out_bytes.clear();return false;}
    return true;
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
bool OpenLogsFolderInExplorer() {
    EnsureDirectories();
    const std::wstring dir = GetLogsDir();
    const HINSTANCE res = ShellExecuteW(nullptr, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<uintptr_t>(res) > 32;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

#endif
} // namespace turbo::storage
