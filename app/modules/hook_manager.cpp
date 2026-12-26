#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "hook_manager.h"
#include "../third_party/minhook/include/MinHook.h"
#include <atomic>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace turbo::hooks {

namespace {
struct ChainEntry {
    void*  detour = nullptr;
    void** orig_slot = nullptr;
};
struct HookChain {
    void* real_trampoline = nullptr;
    std::vector<ChainEntry> entries;
};

std::atomic<bool> g_mh_inited{false};
std::mutex g_chain_mu;
std::unordered_map<void*, HookChain> g_chains;
}

bool Initialize() {
    if (g_mh_inited.load(std::memory_order_acquire)) return true;
    const MH_STATUS st = MH_Initialize();
    if (st == MH_OK || st == MH_ERROR_ALREADY_INITIALIZED) {
        g_mh_inited.store(true, std::memory_order_release);
        return true;
    }
    return false;
}

void Shutdown() {
    if (!g_mh_inited.load(std::memory_order_acquire)) return;
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    {
        std::lock_guard<std::mutex> lk(g_chain_mu);
        g_chains.clear();
    }
    g_mh_inited.store(false, std::memory_order_release);
}

bool CreateAndQueueHook(void* target, void* detour, void** orig_out) {
    if (!target || !detour || !orig_out) return false;
    if (!Initialize()) return false;

    std::lock_guard<std::mutex> lk(g_chain_mu);
    auto it = g_chains.find(target);
    if (it != g_chains.end()) {
        auto& chain = it->second;
        for (const auto& e : chain.entries) {
            if (e.detour == detour) return false; // duplicate registration of same detour
        }
        if (chain.entries.empty() || !chain.real_trampoline) return false;
        // Transparently splice the new detour onto the tail of the chain so
        // telemetry/profiler and functional modules never collide on MH_CreateHook.
        *orig_out = chain.real_trampoline;
        std::atomic_thread_fence(std::memory_order_release);
        void** prev_slot = chain.entries.back().orig_slot;
        InterlockedExchangePointer(prev_slot, detour);
        chain.entries.push_back({detour, orig_out});
        return true;
    }

    void* trampoline = nullptr;
    if (MH_CreateHook(target, detour, &trampoline) != MH_OK || !trampoline) {
        return false;
    }
    *orig_out = trampoline;
    if (MH_QueueEnableHook(target) != MH_OK) {
        MH_RemoveHook(target);
        *orig_out = nullptr;
        return false;
    }
    HookChain chain;
    chain.real_trampoline = trampoline;
    chain.entries.push_back({detour, orig_out});
    g_chains.emplace(target, std::move(chain));
    return true;
}

bool ApplyQueuedHooks() {
    if (!g_mh_inited.load(std::memory_order_acquire)) return false;
    return MH_ApplyQueued() == MH_OK;
}

bool DisableHook(void* target) {
    if (!target || !g_mh_inited.load(std::memory_order_acquire)) return false;
    return MH_DisableHook(target) == MH_OK;
}

bool IsTargetHooked(void* target) noexcept {
    if (!target) return false;
    std::lock_guard<std::mutex> lk(g_chain_mu);
    return g_chains.find(target) != g_chains.end();
}

bool PatchIatSlot(uintptr_t slot_addr, void* detour, void** orig_out) {
    if (!slot_addr || !detour) return false;
    auto** slot = reinterpret_cast<void**>(slot_addr);
    DWORD old_prot = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
        return false;
    }
    if (orig_out) *orig_out = *slot;
    *slot = detour;
    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(void*), old_prot, &dummy);
    return true;
}

bool RestoreIatSlot(uintptr_t slot_addr, void* orig_ptr) {
    if (!slot_addr || !orig_ptr) return false;
    auto** slot = reinterpret_cast<void**>(slot_addr);
    DWORD old_prot = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
        return false;
    }
    *slot = orig_ptr;
    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(void*), old_prot, &dummy);
    return true;
}

} // namespace turbo::hooks
