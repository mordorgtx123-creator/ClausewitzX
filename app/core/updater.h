// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <string>

namespace turbo::updater {

inline constexpr const char* kCurrentVersion = "1.1.1";
// GitHub Releases manifest URL (verified with ECDSA P-256 manifest.json.sig).
// Users or tests can also override it via config.json ("update_manifest_url").
inline constexpr const char* kDefaultManifestUrl =
    "https://github.com/mordorgtx123-creator/ClausewitzX/releases/latest/download/manifest.json";

enum class UpdateState : uint8_t {
    Idle = 0,
    NotConfigured,
    Checking,
    UpToDate,
    UpdateAvailable,
    Skipped,
    Downloading,
    Verifying,
    LaunchingUpdater,
    Failed
};

enum class Hoi4Compat : uint8_t {
    Unknown = 0,
    Compatible,
    Mismatch
};

struct UpdateManifest {
    std::string version;
    std::string download_url;
    std::string release_page_url;
    std::string sha256_zip;
    std::string sha256_version;
    std::string sha256_core;
    std::string hoi4_version; // e.g. "1.20" or "1.20.*" or "1.20.2.0"
    bool clean_cache = true;
    std::string notes_ru;
    std::string notes_en;
};

struct UpdateSnapshot {
    UpdateState state = UpdateState::Idle;
    Hoi4Compat hoi4_compat = Hoi4Compat::Unknown;
    std::string current_version = kCurrentVersion;
    std::string current_hoi4_version;
    std::string manifest_url;
    std::string error_ru;
    std::string error_en;
    UpdateManifest manifest{};
    uint64_t downloaded_bytes = 0;
    uint64_t total_bytes = 0;
};

struct CacheClearResult {
    uint64_t files_removed = 0;
    uint64_t bytes_freed = 0;
    bool ok = true;
};

void Initialize(const std::wstring& exe_path, const std::string& manifest_url,
                const std::string& skipped_version, bool auto_check) noexcept;
void UpdateConfig(const std::string& manifest_url, const std::string& skipped_version) noexcept;
void Shutdown() noexcept;

void StartCheckAsync(bool force = false) noexcept;
void StartDownloadAndApplyAsync(bool relaunch_game) noexcept;
void SkipCurrentVersion() noexcept;
bool OpenReleasePageInBrowser() noexcept;

// Clears runtime caches (sig_cache.bin, boot_cache/*, updates/staging/*).
// Never touches config.json, crash_guard.json, logs, bench recordings, or saves.
CacheClearResult ClearRuntimeCache() noexcept;

// Removes previous-version DLL backup once the new build runs cleanly.
void MarkCurrentBootHealthy() noexcept;

UpdateSnapshot GetSnapshot() noexcept;

// Pure helpers exposed for testing / verification.
int CompareVersions(const std::string& a, const std::string& b) noexcept;
Hoi4Compat CheckHoi4Compatibility(const std::string& current_hoi4_ver,
                                  const std::string& manifest_hoi4_ver) noexcept;
bool IsAllowedUpdateUrl(const std::string& url) noexcept;

} // namespace turbo::updater
