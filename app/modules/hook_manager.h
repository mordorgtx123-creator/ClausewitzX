#pragma once
#include <cstdint>

namespace turbo::hooks {

bool Initialize();
void Shutdown();

bool CreateAndQueueHook(void* target, void* detour, void** orig_out);
bool ApplyQueuedHooks();
bool DisableHook(void* target);
bool IsTargetHooked(void* target) noexcept;

// Safe IAT pointer swap with VirtualProtect restore.
bool PatchIatSlot(uintptr_t slot_addr, void* detour, void** orig_out);
bool RestoreIatSlot(uintptr_t slot_addr, void* orig_ptr);

} // namespace turbo::hooks
