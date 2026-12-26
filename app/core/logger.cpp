#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "logger.h"
// Appending and flushing require different handle rights on Windows. Reopen
// the SAME object (not its path), and never issue any write on this handle.
namespace turbo::log::detail {
static bool SyncAppendFile(HANDLE append) noexcept {
    if(!append||append==INVALID_HANDLE_VALUE)return false;
    const auto sync=ReOpenFile(append,GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,0);
    if(sync==INVALID_HANDLE_VALUE)return false;
    const bool flushed=FlushFileBuffers(sync)!=FALSE;
    const bool closed=CloseHandle(sync)!=FALSE;
    return flushed&&closed;
}
#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
bool ExerciseNewAppendFile(const std::wstring& path,bool& created) noexcept {
    created=false;
    const auto open=[&](DWORD mode){return CreateFileW(path.c_str(),FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,
        nullptr,mode,FILE_ATTRIBUTE_NORMAL,nullptr);};
    auto h=open(CREATE_NEW);if(h==INVALID_HANDLE_VALUE)return false;
    created=true;
    const auto put=[](HANDLE file,const char* data,DWORD size){
        DWORD count=0;return WriteFile(file,data,size,&count,nullptr)!=FALSE&&count==size&&SyncAppendFile(file);
    };
    const bool first=put(h,"first",5);const bool close1=CloseHandle(h)!=FALSE;
    if(!first||!close1)return false;
    h=open(OPEN_EXISTING);if(h==INVALID_HANDLE_VALUE)return false;
    const bool second=put(h,"|next",5);const bool close2=CloseHandle(h)!=FALSE;
    return second&&close2&&!SyncAppendFile(INVALID_HANDLE_VALUE);
}
#endif
} // namespace turbo::log::detail
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "storage.h"
#include <cstdio>
#include <mutex>
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstring>
#include <cstdint>
#include <limits>

namespace turbo::log {

namespace {
std::mutex g_mu;
HANDLE g_file = INVALID_HANDLE_VALUE;
std::atomic<HANDLE> g_crash_handle{INVALID_HANDLE_VALUE};
std::string g_buffer;
std::wstring g_target; // never move old pending bytes to a different file
std::uint64_t g_omitted=0;
void CountOmittedLocked() noexcept {if(g_omitted<(std::numeric_limits<std::uint64_t>::max)())++g_omitted;}

const char* LevelTag(Level lvl) {
    switch (lvl) {
        case Level::Info:  return "INFO";
        case Level::Warn:  return "WARN";
        case Level::Error: return "ERR ";
    }
    return "INFO";
}

bool FlushLocked() {
    if(g_file==INVALID_HANDLE_VALUE)return g_buffer.empty() && !g_omitted;
    auto write=[](std::string_view part) noexcept -> std::size_t {
        DWORD n=0;
        return WriteFile(g_file,part.data(),static_cast<DWORD>(part.size()),&n,nullptr)?static_cast<std::size_t>(n):0u;
    };
    if(!detail::DrainConfirmed(g_buffer,write))return false;
    if(g_omitted){
        char note[160]{};
        const int n=std::snprintf(note,sizeof(note),"[WARN] log backlog/record limit: %llu newer messages omitted; earlier pending bytes retained.\r\n",
            static_cast<unsigned long long>(g_omitted));
        if(n<=0 || static_cast<std::size_t>(n)>=sizeof(note))return false;
        g_buffer.assign(note,static_cast<std::size_t>(n));g_omitted=0;
        return detail::DrainConfirmed(g_buffer,write);
    }
    return true;
}
} // namespace

void Init(const std::wstring& log_path) {
    std::lock_guard<std::mutex> lk(g_mu);
    if(g_file!=INVALID_HANDLE_VALUE){
        if(!FlushLocked())return; // retain the original destination and its unconfirmed suffix
        g_crash_handle.store(INVALID_HANDLE_VALUE, std::memory_order_release);
        CloseHandle(g_file);g_file=INVALID_HANDLE_VALUE;
    }
    if((!g_buffer.empty()||g_omitted) && !g_target.empty() && g_target!=log_path)return;
    g_target=log_path;
    storage::EnsureDirectories();
    g_file = CreateFileW(log_path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    g_crash_handle.store(g_file, std::memory_order_release);
    g_buffer.reserve(16384);
}

void Write(Level lvl, const std::string& msg) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char hdr[64]{};
    const int n = std::snprintf(hdr, sizeof(hdr), "[%04u-%02u-%02u %02u:%02u:%02u.%03u][%s] ",
                                st.wYear, st.wMonth, st.wDay,
                                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                                LevelTag(lvl));
    std::lock_guard<std::mutex> lk(g_mu);
    if(msg.size()>detail::kMaxPendingBytes){CountOmittedLocked();return;}
    std::string fixed;std::string_view body(msg);
    const bool ascii=std::all_of(msg.begin(),msg.end(),[](unsigned char c){return c<0x80;});
    if(!ascii && !MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,msg.data(),static_cast<int>(msg.size()),nullptr,0)){
        fixed=storage::WideToUtf8(storage::Utf8ToWide(msg));body=fixed;
    }
    const auto header=n>0&&static_cast<std::size_t>(n)<sizeof(hdr)?static_cast<std::size_t>(n):0u;
    const auto need=header+body.size()+2u;
    if(!detail::CanQueue(g_buffer.size(),need)){
        (void)FlushLocked();
        if(!detail::CanQueue(g_buffer.size(),need)){CountOmittedLocked();return;}
    }
    g_buffer.append(hdr,header);g_buffer.append(body);g_buffer.append("\r\n");
    if (lvl == Level::Error || g_buffer.size() >= 8192) {
        FlushLocked();
    }
}

void Info(const std::string& msg)  { Write(Level::Info, msg); }
void Warn(const std::string& msg)  { Write(Level::Warn, msg); }
void Error(const std::string& msg) { Write(Level::Error, msg); }

void WriteCrashSafe(const char* msg) noexcept {
    if (!msg || !msg[0]) return;
    const HANDLE h = g_crash_handle.load(std::memory_order_acquire);
    if (h != INVALID_HANDLE_VALUE) {
        const size_t len = std::strlen(msg);
        DWORD written = 0;
        (void)WriteFile(h, msg, static_cast<DWORD>(len), &written, nullptr);
        (void)WriteFile(h, "\r\n", 2u, &written, nullptr);
    } else {
        OutputDebugStringA(msg);
        OutputDebugStringA("\r\n");
    }
}

bool Flush() {
    std::lock_guard<std::mutex> lk(g_mu);
    if(!FlushLocked())return false;
    return g_file==INVALID_HANDLE_VALUE || detail::SyncAppendFile(g_file);
}

bool Shutdown() {
    std::lock_guard<std::mutex> lk(g_mu);
    const bool accepted=FlushLocked(); // any unconfirmed suffix is retained for a same-path reopen
    if(g_file==INVALID_HANDLE_VALUE)return accepted;
    const bool flushed=detail::SyncAppendFile(g_file);
    const bool closed=CloseHandle(g_file)!=FALSE;g_file=INVALID_HANDLE_VALUE;
    return accepted&&flushed&&closed;
}

} // namespace turbo::log
#endif // ordinary log destination is unavailable to native tests
