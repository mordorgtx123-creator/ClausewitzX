#pragma once
#include <new>

// The core is pinned before its workers start. Explicit shutdown stops workers
// outside DllMain. At process exit Windows reclaims this static storage, without
// running a join or a thread destructor under the loader lock.
namespace turbo {
template<class T>
class ProcessLifetime {
    alignas(T) unsigned char bytes_[sizeof(T)];
public:
    ProcessLifetime() { ::new (static_cast<void*>(bytes_)) T{}; }
    ProcessLifetime(const ProcessLifetime&) = delete;
    ProcessLifetime& operator=(const ProcessLifetime&) = delete;
    T& get() noexcept { return *std::launder(reinterpret_cast<T*>(bytes_)); }
};
}
