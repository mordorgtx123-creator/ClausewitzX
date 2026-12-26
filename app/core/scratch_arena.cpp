// SPDX-License-Identifier: MIT
#include "scratch_arena.h"
#include "../hw/cpu_policy.h"
#include <algorithm>
#include <array>
#include <bit>
#include <memory>
namespace turbo::core {
TickScratchArena::TickScratchArena(std::span<std::byte> backing,std::size_t limit) noexcept {
    if(!limit||backing.empty())return;
    std::size_t usable=backing.size();void* start=backing.data();
    if(!std::align(kAlignment,1,start,usable))return;
    base_=static_cast<std::byte*>(start);capacity_=std::min({usable,limit,kHardLimit});
}
void* TickScratchArena::TryAllocate(std::size_t n,std::size_t a) noexcept {
    if(!n || !std::has_single_bit(a) || a>kHardLimit || n>capacity_-used_)return nullptr;
    a=std::max(a,kAlignment); void* ptr=base_+used_; auto room=capacity_-used_;
    if(!std::align(a,n,ptr,room))return nullptr;
    used_=capacity_-room+n; return ptr;
}
TickScratchArena::Checkpoint TickScratchArena::Mark() const noexcept {
    Checkpoint m{}; m.owner=this;m.generation=generation_;m.cursor=used_;return m;
}
bool TickScratchArena::Rewind(Checkpoint m) noexcept {
    if(m.owner!=this||m.generation!=generation_||m.cursor>used_)return false;
    used_=m.cursor;++generation_;return true;
}
void TickScratchArena::Reset() noexcept {used_=0;++generation_;}
namespace {
struct alignas(64) Slot {
    std::array<std::byte,960> bytes{}; TickScratchArena arena{std::span<std::byte>{bytes}};
};
static_assert(sizeof(Slot)==TickScratchArena::kThreadFootprint && sizeof(Slot)==hw::kWorkerScratchFootprint);
}
TickScratchArena& ThreadTickScratch() noexcept {static thread_local Slot slot;return slot.arena;}
} // namespace turbo::core
