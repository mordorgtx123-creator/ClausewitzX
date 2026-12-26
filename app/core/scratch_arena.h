// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
namespace turbo::core {
// Owner-thread only. Caller storage and arena address must remain stable. Reset/Rewind
// invalidate all later allocations and all old checkpoints; no C++ destructors are run.
class TickScratchArena {
public:
    static constexpr std::size_t kAlignment=64, kHardLimit=65536, kThreadFootprint=1024;
    // Limit counts usable aligned bytes, not unused padding before the first block.
    explicit TickScratchArena(std::span<std::byte>,std::size_t limit=kHardLimit) noexcept;
    TickScratchArena(const TickScratchArena&)=delete;
    TickScratchArena& operator=(const TickScratchArena&)=delete;
    struct Checkpoint {
    private: friend class TickScratchArena;
        const TickScratchArena* owner=nullptr; std::uint64_t generation=0; std::size_t cursor=0;
    };
    void* TryAllocate(std::size_t bytes,std::size_t alignment=kAlignment) noexcept;
    Checkpoint Mark() const noexcept;
    bool Rewind(Checkpoint) noexcept;
    void Reset() noexcept;
    std::size_t Used() const noexcept {return used_;}
    std::size_t Capacity() const noexcept {return capacity_;}
private:
    std::byte* base_=nullptr; std::size_t capacity_=0,used_=0; std::uint64_t generation_=1;
};
// Acquire once at worker startup (MinGW may initialize its TLS runtime). Keep the
// returned reference on the hot path. The whole fixed worker slot is 1024 B.
TickScratchArena& ThreadTickScratch() noexcept;
} // namespace turbo::core
