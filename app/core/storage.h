#pragma once
#include <cstdint>
#include <string>

namespace turbo::storage {

// Allows unit tests to isolate runtime storage from real %LOCALAPPDATA%.
void SetRootOverrideForTests(const std::wstring& root_dir);
void ClearRootOverrideForTests();

std::wstring GetRootDir();
std::wstring GetLogsDir();
std::wstring GetCacheDir();
std::wstring GetBenchDir();
std::wstring GetDumpsDir();

std::wstring GetConfigPath();
std::wstring GetCrashGuardPath();
std::wstring GetSigCachePath();
std::wstring GetHwProfilePath();
std::wstring GetCoreLogPath();

bool EnsureDirectories();
bool WriteFileAtomicW(const std::wstring& target_path, const void* data, size_t size);
bool WriteTextAtomicW(const std::wstring& target_path, const std::string& utf8_text);
bool ReadFileBytesW(const std::wstring& path, std::string& out_bytes);
constexpr bool DefinitelyMissingWinError(bool found,uint32_t last_error) noexcept {
    return !found && (last_error==2u || last_error==3u); // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND only
}
bool DefinitelyMissingW(const std::wstring& path) noexcept;
bool OpenLogsFolderInExplorer();

std::string WideToUtf8(const std::wstring& w);
std::wstring Utf8ToWide(const std::string& s);

} // namespace turbo::storage
