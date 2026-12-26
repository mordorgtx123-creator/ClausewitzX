#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dbghelp.h>
#include "crash_guard.h"
#include "json_mini.h"
#include "logger.h"
#include "storage.h"
#include "auto_repair.h"
#include <limits>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <mutex>

namespace turbo {

namespace {

std::mutex g_cg_mu;
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
CrashGuard* g_installed_guard = nullptr;
LPTOP_LEVEL_EXCEPTION_FILTER g_prev_filter = nullptr;
std::atomic<bool> g_minidumps_enabled{true};
std::wstring g_active_guard_path;

using FnMiniDumpWriteDump = BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, MINIDUMP_TYPE,
                                          PMINIDUMP_EXCEPTION_INFORMATION,
                                          PMINIDUMP_USER_STREAM_INFORMATION,
                                          PMINIDUMP_CALLBACK_INFORMATION);

bool WriteCrashDumpSafe(EXCEPTION_POINTERS* ep) {
    if (!g_minidumps_enabled.load(std::memory_order_relaxed)) return false;
    // Resolve from Windows itself, never from the game/current directory.
    // Use an absolute name as well as a constrained dependency search. If the
    // trusted path cannot be obtained, skip this optional diagnostic.
    wchar_t system_component[MAX_PATH]{};
    constexpr wchar_t leaf[]=L"\\dbghelp.dll";
    constexpr auto capacity=sizeof(system_component)/sizeof(system_component[0]);
    constexpr auto leaf_size=sizeof(leaf)/sizeof(leaf[0]);
    const UINT n=GetSystemDirectoryW(system_component,static_cast<UINT>(capacity));
    if(n==0||n>capacity-leaf_size)return false;
    std::copy_n(leaf,leaf_size,system_component+n);
    HMODULE dbg = LoadLibraryExW(system_component,nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dbg) return false;
    auto fn = reinterpret_cast<FnMiniDumpWriteDump>(reinterpret_cast<void*>(GetProcAddress(dbg, "MiniDumpWriteDump")));
    if (!fn) return false;

    storage::EnsureDirectories();
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t fname[128]{};
    swprintf(fname, 128, L"\\crash_%04u%02u%02u_%02u%02u%02u.dmp",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    const std::wstring dump_path = storage::GetDumpsDir() + fname;

    HANDLE hf = CreateFileW(dump_path.c_str(), GENERIC_WRITE, 0, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    MINIDUMP_EXCEPTION_INFORMATION mei{};
    mei.ThreadId = GetCurrentThreadId();
    mei.ExceptionPointers = ep;
    mei.ClientPointers = FALSE;
    const BOOL ok = fn(GetCurrentProcess(), GetCurrentProcessId(), hf, MiniDumpNormal, &mei, nullptr, nullptr);
    CloseHandle(hf);
    return ok != FALSE;
}

LONG WINAPI TurboUnhandledExceptionFilter(EXCEPTION_POINTERS* ep) {
    // Missing exception information is not evidence that any module crashed.
    if (!ep || !ep->ExceptionRecord)
        return g_prev_filter ? g_prev_filter(ep) : EXCEPTION_CONTINUE_SEARCH;
    char addr_buf[64]{};
    char mod_buf[MAX_PATH]{};
    DWORD code = 0;

    if (ep && ep->ExceptionRecord) {
        code = ep->ExceptionRecord->ExceptionCode;
        void* addr = ep->ExceptionRecord->ExceptionAddress;
        std::snprintf(addr_buf, sizeof(addr_buf), "0x%p", addr);

        HMODULE hMod = nullptr;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               static_cast<LPCSTR>(addr), &hMod) && hMod) {
            char full[MAX_PATH]{};
            if (GetModuleFileNameA(hMod, full, MAX_PATH) > 0) {
                const char* sl = strrchr(full, '\\');
                std::snprintf(mod_buf, sizeof(mod_buf), "%s", sl ? (sl + 1) : full);
            }
        }
    }

    // Lock-free crash-safe log line (never acquires logger mutex — avoids deadlock).
    void* frames[16]{};
    const USHORT captured = CaptureStackBackTrace(0, 16, frames, nullptr);
    char msg[512]{};
    std::snprintf(msg, sizeof(msg),
                  "[CRASH] UNHANDLED EXCEPTION code=0x%08lX addr=%s module=%s frames=%u",
                  static_cast<unsigned long>(code), addr_buf,
                  mod_buf[0] ? mod_buf : "unknown", static_cast<unsigned>(captured));
    log::WriteCrashSafe(msg);

    const bool dump_ok = WriteCrashDumpSafe(ep);

    // Update crash_guard.json synchronously if possible with accurate dump status.
    if (!g_active_guard_path.empty()) {
        std::string raw;
        json::Value root = json::Value::MakeObject();
        if (storage::ReadFileBytesW(g_active_guard_path, raw)) {
            json::Parse(raw, root);
        }
        char reason[128]{};
        std::snprintf(reason, sizeof(reason), "Exception 0x%08lX in %s",
                      static_cast<unsigned long>(code), mod_buf[0] ? mod_buf : "unknown");
        root.Set("in_progress", json::Value::MakeBool(true));
        root.Set("had_real_exception", json::Value::MakeBool(true));
        root.Set("last_exit_kind", json::Value::MakeString(dump_ok ? "REAL_EXCEPTION_MINIDUMP" : "REAL_EXCEPTION_NO_DUMP"));
        root.Set("last_crash_reason", json::Value::MakeString(reason));
        root.Set("last_crash_addr", json::Value::MakeString(addr_buf));
        root.Set("last_crash_module", json::Value::MakeString(mod_buf));
        storage::WriteTextAtomicW(g_active_guard_path, json::Dump(root, true));
    }

    if (g_prev_filter) {
        return g_prev_filter(ep);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#endif // native tests have only ordinary explicit-path persistence, no exception hooks
} // namespace

CrashGuard::CrashGuard(std::wstring state_path) : path_override_(std::move(state_path)) {}

std::wstring CrashGuard::Path() const {
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
    return path_override_.empty() ? storage::GetCrashGuardPath() : path_override_;
#else
    return path_override_; // no implicit user path in native tests
#endif
}

bool CrashGuard::HadCrashOnPreviousLaunch() const {
    std::lock_guard lock(g_cg_mu);return crashed_last_run_;
}
CrashGuardState CrashGuard::State() const {
    std::lock_guard lock(g_cg_mu);return state_;
}
bool CrashGuard::Load() {
    std::lock_guard lock(g_cg_mu);return LoadUnlocked();
}
bool CrashGuard::Save() const {
    std::lock_guard lock(g_cg_mu);return SaveUnlocked();
}

bool CrashGuard::LoadUnlocked() {
    std::string raw;
    if (Path().empty() || !health::detail::ReadRegular(Path(),raw)) return false;

    json::Value root;
    const auto decoded=raw.starts_with("\xef\xbb\xbf")?raw.substr(3):raw;
    if (!health::detail::ParseObject(decoded,root))return false;
    const auto* s=root.Get("session_id");const auto* n=root.Get("consecutive_crashes");
    const auto* pending=root.Get("in_progress");const auto* exception=root.Get("had_real_exception");
    const auto* fallback=root.Get("safe_fallback_active");const auto* q=root.Get("quarantined_modules");
    if(!s||s->type!=json::Value::Type::Int||s->i<0||!n||n->type!=json::Value::Type::Int||n->i<0||
       !pending||!pending->IsBool()||!exception||!exception->IsBool()||!fallback||!fallback->IsBool()||
       !q||!q->IsArray()||!std::all_of(q->arr.begin(),q->arr.end(),[](const auto& v){return v.IsString();}))return false;

    state_.session_id = static_cast<uint64_t>(root.GetInt("session_id", 0));
    state_.in_progress = root.GetBool("in_progress", false);
    state_.had_real_exception = root.GetBool("had_real_exception", false);
    state_.exe_sha256 = root.GetString("exe_sha256", "");
    state_.last_changed_module = root.GetString("last_changed_module", "");
    state_.consecutive_crashes = static_cast<uint32_t>(std::min<int64_t>(n->i,UINT32_MAX));
    state_.safe_fallback_active = root.GetBool("safe_fallback_active", false);
    state_.last_exit_kind = root.GetString("last_exit_kind", "CLEAN");
    state_.last_crash_reason = root.GetString("last_crash_reason", "");
    state_.last_crash_addr = root.GetString("last_crash_addr", "");
    state_.last_crash_module = root.GetString("last_crash_module", "");
    // Older clean records sometimes retained a reason/address from an earlier crash.
    if (!state_.in_progress && !state_.had_real_exception && state_.consecutive_crashes==0 &&
        state_.last_exit_kind=="CLEAN") {
        state_.last_crash_reason.clear();
        state_.last_crash_addr.clear();
        state_.last_crash_module.clear();
    }

    state_.active_modules.clear();
    if (const auto* arr = root.Get("active_modules"); arr && arr->IsArray()) {
        for (const auto& v : arr->arr) {
            if (v.IsString()) state_.active_modules.push_back(v.s);
        }
    }

    state_.inactive_reasons.clear();
    if (const auto* obj = root.Get("inactive_reasons"); obj && obj->IsObject()) {
        for (const auto& kv : obj->obj) {
            if (kv.second.IsString()) state_.inactive_reasons[kv.first] = kv.second.s;
        }
    }

    state_.quarantined_modules.clear();
    if (const auto* arr = root.Get("quarantined_modules"); arr && arr->IsArray()) {
        for (const auto& v : arr->arr) {
            if (v.IsString()) state_.quarantined_modules.push_back(v.s);
        }
    }
    expected_bytes_=std::move(raw);read_snapshot_=true;
    return true;
}

bool CrashGuard::SaveUnlocked() const {
    json::Value root = json::Value::MakeObject();
    root.Set("session_id", json::Value::MakeInt(static_cast<int64_t>(state_.session_id)));
    root.Set("in_progress", json::Value::MakeBool(state_.in_progress));
    root.Set("had_real_exception", json::Value::MakeBool(state_.had_real_exception));
    root.Set("exe_sha256", json::Value::MakeString(state_.exe_sha256));
    root.Set("last_changed_module", json::Value::MakeString(state_.last_changed_module));
    root.Set("consecutive_crashes", json::Value::MakeInt(static_cast<int64_t>(state_.consecutive_crashes)));
    root.Set("safe_fallback_active", json::Value::MakeBool(state_.safe_fallback_active));
    root.Set("last_exit_kind", json::Value::MakeString(state_.last_exit_kind));
    root.Set("last_crash_reason", json::Value::MakeString(state_.last_crash_reason));
    root.Set("last_crash_addr", json::Value::MakeString(state_.last_crash_addr));
    root.Set("last_crash_module", json::Value::MakeString(state_.last_crash_module));

    json::Value act = json::Value::MakeArray();
    for (const auto& m : state_.active_modules) act.Push(json::Value::MakeString(m));
    root.Set("active_modules", std::move(act));

    json::Value inact = json::Value::MakeObject();
    for (const auto& kv : state_.inactive_reasons) inact.Set(kv.first, json::Value::MakeString(kv.second));
    root.Set("inactive_reasons", std::move(inact));

    json::Value q = json::Value::MakeArray();
    for (const auto& m : state_.quarantined_modules) q.Push(json::Value::MakeString(m));
    root.Set("quarantined_modules", std::move(q));

    if(storage_blocked_||Path().empty())return false;
    std::string bytes;
    if(read_snapshot_){
        // Keep unknown future fields, original numeric spellings, and any BOM.
        if(!health::detail::MergeObjectFields(expected_bytes_,root,bytes))return false;
    }else bytes=json::Dump(root,true);
    const bool saved=read_snapshot_?health::detail::WriteIfUnchanged(Path(),expected_bytes_,bytes):health::detail::WriteNew(Path(),bytes);
    if(saved){expected_bytes_.swap(bytes);read_snapshot_=true;}
    return saved;
}

CrashGuardState CrashGuard::BeginSession(const std::string& exe_sha256,
                                         const std::vector<std::string>& candidate_modules,
                                         const std::string& last_changed_module) {
    std::lock_guard<std::mutex> lk(g_cg_mu);
    crashed_last_run_ = false;
    if(!LoadUnlocked()){
        if(!storage::DefinitelyMissingW(Path())){
            storage_blocked_=true;state_.safe_fallback_active=true;
            state_.last_crash_reason="Previous protection unreadable; retained on disk";
            return state_;
        }
        // A missing file may be created exclusively; never reuse an old in-memory
        // snapshot if another writer removed it.
        if(read_snapshot_){storage_blocked_=true;state_.safe_fallback_active=true;return state_;}
    }

    if (state_.in_progress) {
        crashed_last_run_ = true;
        if(state_.consecutive_crashes<UINT32_MAX)++state_.consecutive_crashes;

        if (state_.had_real_exception) {
            if (state_.last_exit_kind != "REAL_EXCEPTION_MINIDUMP" &&
                state_.last_exit_kind != "REAL_EXCEPTION_NO_DUMP") {
                state_.last_exit_kind = "REAL_EXCEPTION_NO_DUMP";
            }
        } else {
            state_.last_exit_kind = "UNCLEAN_EXIT_NO_DUMP";
        }

        if (state_.consecutive_crashes >= 2) {
            state_.safe_fallback_active = true;
            if (state_.last_crash_reason.empty()) {
                state_.last_crash_reason = state_.last_exit_kind + ": 2+ consecutive unclean shutdowns — Safe Fallback activated";
            }
        } else {
            // Neither list order nor a remembered UI change establishes a culprit.
            // A recorded exception may trigger global protection but cannot blame an individual module.
            if(state_.had_real_exception)state_.safe_fallback_active=true;
            if (state_.last_crash_reason.empty()) {
                state_.last_crash_reason = state_.had_real_exception
                    ? (state_.last_exit_kind + ": unhandled exception on previous launch")
                    : "UNCLEAN_EXIT_NO_DUMP: process ended before 45s stability window without unhandled exception";
            }
        }
    }

    if(state_.session_id<static_cast<uint64_t>(INT64_MAX))++state_.session_id;
    state_.in_progress = true;
    state_.had_real_exception = false;
    state_.exe_sha256 = exe_sha256;
    state_.active_modules = candidate_modules;
    state_.last_changed_module = last_changed_module; // do not carry a previous session's hint forward

    if(!SaveUnlocked()){
        state_.safe_fallback_active=true;
        state_.last_crash_reason="Session protection could not be persisted";
    }
    return state_;
}

bool CrashGuard::UpdateActiveModules(const std::vector<std::string>& active_modules,
                                     const std::map<std::string, std::string>& inactive_reasons,
                                     const std::string& last_changed_module) {
    std::lock_guard<std::mutex> lk(g_cg_mu);
    return PersistCrashProtection(state_,[&](CrashGuardState& s){
        s.active_modules=active_modules;s.inactive_reasons=inactive_reasons;
        if(!last_changed_module.empty())s.last_changed_module=last_changed_module;
    },[&]{return SaveUnlocked();});
}

bool CrashGuard::MarkStable() {
    std::lock_guard<std::mutex> lk(g_cg_mu);
    return PersistCrashProtection(state_,[](CrashGuardState& s){
        s.in_progress=false;s.had_real_exception=false;s.consecutive_crashes=0;
        s.last_exit_kind="CLEAN";s.last_crash_reason.clear();s.last_crash_addr.clear();s.last_crash_module.clear();
    },[&]{return SaveUnlocked();});
}

void CrashGuard::MarkCleanExitIfNoException() noexcept {
    try {
        std::lock_guard<std::mutex> lk(g_cg_mu);
        if (state_.had_real_exception || !state_.in_progress) return;
        (void)PersistCrashProtection(state_, [](CrashGuardState& s) {
            s.in_progress = false;
            s.consecutive_crashes = 0;
            s.last_exit_kind = "CLEAN";
        }, [&] { return SaveUnlocked(); });
    } catch (...) {}
}

bool CrashGuard::IsQuarantined(const std::string& module_id) const {
    std::lock_guard<std::mutex> lk(g_cg_mu);
    return std::find(state_.quarantined_modules.begin(), state_.quarantined_modules.end(), module_id) !=
           state_.quarantined_modules.end();
}

bool CrashGuard::IsSafeFallbackActive() const {
    std::lock_guard<std::mutex> lk(g_cg_mu);return state_.safe_fallback_active;
}
bool CrashGuard::RetryQuarantinedModule(const std::string& module_id) {
    std::lock_guard<std::mutex> lk(g_cg_mu);
    if(std::find(state_.quarantined_modules.begin(),state_.quarantined_modules.end(),module_id)==state_.quarantined_modules.end())return false;
    return PersistCrashProtection(state_,[&](CrashGuardState& s){
        s.quarantined_modules.erase(std::remove(s.quarantined_modules.begin(),s.quarantined_modules.end(),module_id),s.quarantined_modules.end());
        s.last_changed_module=module_id;
    },[&]{return SaveUnlocked();});
}

bool CrashGuard::ResetSafeFallback() {
    std::lock_guard<std::mutex> lk(g_cg_mu);
    return PersistCrashProtection(state_,[](CrashGuardState& s){
        s.safe_fallback_active=false;s.consecutive_crashes=0;s.quarantined_modules.clear();
    },[&]{return SaveUnlocked();});
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
void CrashGuard::InstallExceptionFilter(bool enable_minidumps) {
    std::lock_guard<std::mutex> lk(g_cg_mu);
    g_minidumps_enabled.store(enable_minidumps, std::memory_order_relaxed);
    g_active_guard_path = Path();
    if (!g_installed_guard) {
        g_installed_guard = this;
        g_prev_filter = SetUnhandledExceptionFilter(&TurboUnhandledExceptionFilter);
    }
}

void CrashGuard::UninstallExceptionFilter() {
    std::lock_guard<std::mutex> lk(g_cg_mu);
    if (g_installed_guard == this) {
        SetUnhandledExceptionFilter(g_prev_filter);
        g_prev_filter = nullptr;
        g_installed_guard = nullptr;
        g_active_guard_path.clear();
    }
}

#endif
} // namespace turbo
