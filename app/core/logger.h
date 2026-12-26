#pragma once
#include <string>
#include <string_view>
#include <cstddef>

namespace turbo::log {

enum class Level { Info, Warn, Error };
namespace detail {
// Write confirms exactly a leading byte count (0 = no progress). Only confirmed
// bytes leave the queue, not the whole input, on a short write or a later failure.
inline constexpr std::size_t kMaxPendingBytes=1024u*1024u;
inline constexpr bool CanQueue(std::size_t queued,std::size_t record) noexcept {
    return queued<=kMaxPendingBytes && record<=kMaxPendingBytes-queued;
}
template<class Write> bool DrainConfirmed(std::string& pending,Write&& write) noexcept {
    const std::string_view input(pending);std::size_t done=0;
    while(done<input.size()){
        constexpr std::size_t chunk=64u*1024u;
        const auto remaining=input.size()-done;
        const auto part=input.substr(done,remaining<chunk?remaining:chunk);
        std::size_t n=0;try{n=write(part);}catch(...){break;}
        if(!n || n>part.size())break;
        done+=n;
    }
    if(done)pending.erase(0,done);
    return pending.empty();
}
#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
// Test-only, CREATE_NEW; the caller owns cleanup iff created is true.
bool ExerciseNewAppendFile(const std::wstring&,bool& created) noexcept;
#endif
} // namespace detail

void Init(const std::wstring& log_path);
void Write(Level lvl, const std::string& msg);
void Info(const std::string& msg);
void Warn(const std::string& msg);
void Error(const std::string& msg);
// Lock-free, allocation-free write for unhandled exception filters.
void WriteCrashSafe(const char* msg) noexcept;
bool Flush(); // false includes an OS flush failure; accepted bytes are not sent twice
bool Shutdown();

} // namespace turbo::log
