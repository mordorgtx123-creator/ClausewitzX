#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include <utility>

namespace turbo {

struct CrashGuardState {
    uint64_t session_id = 0;
    bool in_progress = false;
    bool had_real_exception = false;
    std::string exe_sha256;
    std::vector<std::string> active_modules;
    std::map<std::string, std::string> inactive_reasons;
    std::string last_changed_module;
    std::vector<std::string> quarantined_modules;
    uint32_t consecutive_crashes = 0;
    bool safe_fallback_active = false;
    std::string last_exit_kind = "CLEAN";
    std::string last_crash_reason;
    std::string last_crash_addr;
    std::string last_crash_module;
};

// Cold transaction: preserve the entire previously effective protection if persistence fails.
// Caller serializes access; the write callback is exercised by native test doubles.
template<class Change,class Store> bool PersistCrashProtection(CrashGuardState& current,Change change,Store save){
    CrashGuardState before=current;
    try{change(current);if(save())return true;}catch(...){current=std::move(before);throw;}
    current=std::move(before);return false;
}

class CrashGuard {
public:
    explicit CrashGuard(std::wstring state_path = L"");

    // Loads prior crash_guard.json, evaluates crashes, updates quarantine/Safe Fallback,
    // and atomically writes in_progress=true for the new session.
    CrashGuardState BeginSession(const std::string& exe_sha256,
                                 const std::vector<std::string>& candidate_modules,
                                 const std::string& last_changed_module);

    // Records the actual enabled modules and reasons for inactive ones once activation/reconfig finishes.
    bool UpdateActiveModules(const std::vector<std::string>& active_modules,
                             const std::map<std::string, std::string>& inactive_reasons = {},
                             const std::string& last_changed_module = "");

    // Called on clean shutdown or after 45s stabilization timer.
    bool MarkStable();
    // Called on clean window destroy when no unhandled exception occurred.
    void MarkCleanExitIfNoException() noexcept;

    bool IsQuarantined(const std::string& module_id) const;
    bool IsSafeFallbackActive() const; // synchronized with persistence/reset
    bool HadCrashOnPreviousLaunch() const;
    CrashGuardState State() const; // owned snapshot; no reference escaped after unlocking

    // UI "Try Again" actions
    bool RetryQuarantinedModule(const std::string& module_id);
    bool ResetSafeFallback(); // reports the write completed under the state mutex

    // Exception filter installation (chained to original handler)
    void InstallExceptionFilter(bool enable_minidumps);
    void UninstallExceptionFilter();

    bool Save() const;
    bool Load();

private:
    std::wstring Path() const;
    bool LoadUnlocked();
    bool SaveUnlocked() const;

    std::wstring path_override_;
    CrashGuardState state_;
    bool crashed_last_run_ = false;
    bool storage_blocked_=false;
    mutable bool read_snapshot_=false;
    mutable std::string expected_bytes_;

};

} // namespace turbo
